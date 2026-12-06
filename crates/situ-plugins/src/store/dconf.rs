use super::*;
/// GLib parses and prints the native GVariant (no guesses from CLI display text).
/// A dconf client and Python GI's standard GLib binding suffice; no DConf typelib.
const BATCH_ACCESS: &str = r#"import json,os,subprocess,sys
from gi.repository import GLib
dconf=os.environ['SITU_DCONF_BIN']
req=json.loads(sys.stdin.read())
loc=req['loc']
def call(*args):
    return subprocess.run([dconf,*args],check=True,stdout=subprocess.PIPE).stdout.decode('utf-8')
def read_key(k):
    text=call('read',loc+k).strip()
    if not text: return None
    v=GLib.Variant.parse(None,text,None,None)
    return {'type':'gvariant','value':{'signature':v.get_type_string(),'text':v.print_(True)}}
out=[]
for op in req['ops']:
    k=op['key']
    if op['mode']=='read':
        out.append({'value':read_key(k)})
    else:
        v=op['value']
        if v is None: call('reset',loc+k)
        else:
            x=v['value']
            arg=GLib.Variant.parse(GLib.VariantType.new(x['signature']),x['text'],None,None)
            text=arg.print_(True)
            if x['text']!=text: raise ValueError('canonical GVariant text required')
            call('write',loc+k,text)
        out.append({'value':read_key(k)})
print(json.dumps(out))"#;

fn invoke(loc: &str, ops: &[V]) -> Result<Vec<V>> {
    let python = situ_pal::find_program("python3", &["/usr/bin/python3", "/bin/python3"])
        .context("E_DCONF_ACCESS: python3 required")?;
    let dconf = situ_pal::find_program("dconf", &["/usr/bin/dconf", "/bin/dconf"])
        .context("E_DCONF_ACCESS: dconf required")?;
    let mut c = Command::new(python);
    c.args(["-I", "-c", BATCH_ACCESS])
        .env("SITU_DCONF_BIN", dconf);
    let payload = serde_json::to_vec(&json!({"loc": loc, "ops": ops}))?;
    let timeout_ms = (10_000u64 + (ops.len() as u64) * 1_000).min(120_000);
    let o = run_input(c, timeout_ms, &payload)?;
    ensure!(
        o.status.success(),
        "E_DCONF_ACCESS: dconf and python3-gi required"
    );
    let rows: Vec<V> = serde_json::from_slice(&o.stdout)?;
    ensure!(rows.len() == ops.len(), "E_DCONF_ACCESS");
    Ok(rows.into_iter().map(|r| r["value"].clone()).collect())
}

pub(super) fn read_batch(loc: &str, keys: &[&str]) -> Result<Vec<V>> {
    let ops: Vec<V> = keys
        .iter()
        .map(|k| json!({"mode": "read", "key": k}))
        .collect();
    invoke(loc, &ops)
}

pub(super) fn apply_batch(loc: &str, items: &[V]) -> Result<Vec<V>> {
    let keys: Vec<&str> = items
        .iter()
        .map(|i| field(i, "key"))
        .collect::<Result<_>>()?;
    let before = match read_batch(loc, &keys) {
        Ok(v) => v,
        Err(_) => {
            return Ok(items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    if idx == 0 {
                        json!({"key": item["key"], "op_id": item["op_id"], "outcome": "not_committed", "code": "E_STORE_READ"})
                    } else {
                        json!({"key": item["key"], "op_id": item["op_id"], "outcome": "not_committed"})
                    }
                })
                .collect());
        }
    };
    let mut replies = Vec::with_capacity(items.len());
    let mut ops_to_write = Vec::new();
    let mut write_indices = Vec::new();
    let mut stop = false;
    for (idx, (item, current)) in items.iter().zip(before).enumerate() {
        let k = field(item, "key")?;
        let id = &item["op_id"];
        if stop || current != item["expected"] {
            stop = true;
            replies.push(
                json!({"key": k, "op_id": id, "outcome": "not_committed", "activation": "active"}),
            );
            continue;
        }
        ops_to_write.push(json!({"mode": "write", "key": k, "value": item["value"]}));
        write_indices.push(idx);
        replies.push(json!({"key": k, "op_id": id, "outcome": "unknown", "activation": "active"}));
    }
    if !ops_to_write.is_empty()
        && let Ok(observed) = invoke(loc, &ops_to_write)
    {
        for (slot_idx, actual) in write_indices.into_iter().zip(observed) {
            if actual == items[slot_idx]["value"] {
                replies[slot_idx]["outcome"] = json!("committed");
            }
        }
    }
    Ok(replies)
}
