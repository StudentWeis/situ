use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use plist::Value as P;

const BATCH_ACCESS: &str = r#"ObjC.import('Foundation')
ObjC.import('CoreFoundation')
function run(){
 const raw=$.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile
 const text=ObjC.unwrap($.NSString.alloc.initWithDataEncoding(raw,$.NSUTF8StringEncoding))
 const req=JSON.parse(text)
 const dom=(req.domain==='NSGlobalDomain'||req.domain==='.GlobalPreferences')
   ? $.kCFPreferencesAnyApplication
   : $(req.domain)
 const user=$.kCFPreferencesCurrentUser
 const host=$.kCFPreferencesAnyHost
 const readVal=k=>{
   const r=$.CFPreferencesCopyValue($(k),dom,user,host)
   const v=ObjC.castRefToObject(r)
   if(!v||v.isNil())return null
   const bytes=$.NSPropertyListSerialization.dataWithPropertyListFormatOptionsError(v,200,0,null)
   if(!bytes||bytes.isNil())throw Error('plist')
   return ObjC.unwrap(bytes.base64EncodedStringWithOptions(0))
 }
 const decodeVal=b64=>{
   const bytes=$.NSData.alloc.initWithBase64EncodedStringOptions($(b64),0)
   const value=$.NSPropertyListSerialization.propertyListWithDataOptionsFormatError(bytes,0,null,null)
   if(!value||value.isNil())throw Error('plist')
   return value
 }
 const out=[]
 for(const op of req.ops){
   if(op.mode==='read'){
     out.push({value:readVal(op.key)})
   }else{
     if(op.mode==='set'){
       $.CFPreferencesSetValue($(op.key),ObjC.castObjectToRef(decodeVal(op.b64)),dom,user,host)
     }else{
       $.CFPreferencesSetValue($(op.key),null,dom,user,host)
     }
     if(!$.CFPreferencesSynchronize(dom,user,host))throw Error('synchronize')
     out.push({value:readVal(op.key)})
   }
 }
 return JSON.stringify(out)
}"#;

fn pack(v: &V) -> Result<P> {
    let x = &v["value"];
    Ok(match field(v, "type")? {
        "bool" => P::Boolean(x.as_bool().context("E_STORE_TYPE")?),
        "int" => P::Integer(x.as_i64().context("E_STORE_TYPE")?.into()),
        "float" => P::Real(x.as_f64().context("E_STORE_TYPE")?),
        "string" => P::String(x.as_str().context("E_STORE_TYPE")?.into()),
        "data" => {
            let bytes: Vec<u8> = serde_json::from_value(x.clone()).context("E_STORE_TYPE")?;
            P::Data(bytes)
        }
        "date" => {
            let raw = x.as_str().context("E_STORE_TYPE")?;
            let date =
                plist::Date::from_xml_format(raw).map_err(|_| anyhow::anyhow!("E_STORE_TYPE"))?;
            P::Date(date)
        }
        "array" => P::Array(
            x.as_array()
                .context("E_STORE_TYPE")?
                .iter()
                .map(pack)
                .collect::<Result<_>>()?,
        ),
        "object" => P::Dictionary(
            x.as_object()
                .context("E_STORE_TYPE")?
                .iter()
                .map(|(k, v)| Ok((k.clone(), pack(v)?)))
                .collect::<Result<_>>()?,
        ),
        _ => bail!("E_STORE_TYPE"),
    })
}

fn unpack(v: P) -> Result<V> {
    let (t, x) = match v {
        P::Boolean(x) => ("bool", json!(x)),
        P::Integer(x) => ("int", json!(x.as_signed().context("E_STORE_TYPE")?)),
        P::Real(x) => {
            ensure!(x.is_finite(), "E_STORE_TYPE");
            ("float", json!(x))
        }
        P::String(x) => ("string", json!(x)),
        P::Data(x) => ("data", json!(x)),
        P::Date(x) => ("date", json!(x.to_xml_format())),
        P::Array(x) => (
            "array",
            V::Array(x.into_iter().map(unpack).collect::<Result<_>>()?),
        ),
        P::Dictionary(x) => (
            "object",
            V::Object(
                x.into_iter()
                    .map(|(k, v)| Ok((k, unpack(v)?)))
                    .collect::<Result<_>>()?,
            ),
        ),
        _ => bail!("E_STORE_TYPE"),
    };
    Ok(json!({"type":t,"value":x}))
}

fn decode_b64(val: &V) -> Result<V> {
    if val.is_null() {
        return Ok(V::Null);
    }
    let s = val.as_str().context("E_DEFAULTS_ACCESS")?;
    unpack(P::from_reader(std::io::Cursor::new(STANDARD.decode(s)?))?)
}

fn invoke(domain: &str, ops: &[V]) -> Result<Vec<V>> {
    let mut c = Command::new("/usr/bin/osascript");
    c.args(["-l", "JavaScript", "-e", BATCH_ACCESS]);
    let payload = serde_json::to_vec(&json!({"domain": domain, "ops": ops}))?;
    let timeout_ms = (10_000u64 + (ops.len() as u64) * 1_000).min(120_000);
    let o = run_input(c, timeout_ms, &payload)?;
    ensure!(o.status.success(), "E_DEFAULTS_ACCESS");
    let rows: Vec<V> = serde_json::from_slice(&o.stdout)?;
    ensure!(rows.len() == ops.len(), "E_DEFAULTS_ACCESS");
    rows.iter().map(|r| decode_b64(&r["value"])).collect()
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
        let v = &item["value"];
        let op = if v.is_null() {
            json!({"mode": "unset", "key": k})
        } else {
            let mut b = Vec::new();
            pack(v)?.to_writer_binary(&mut b)?;
            json!({"mode": "set", "key": k, "b64": STANDARD.encode(b)})
        };
        ops_to_write.push(op);
        write_indices.push(idx);
        replies.push(json!({"key": k, "op_id": id, "outcome": "unknown", "activation": "active"}));
    }
    if !ops_to_write.is_empty() {
        match invoke(loc, &ops_to_write) {
            Ok(observed) => {
                for (slot_idx, actual) in write_indices.into_iter().zip(observed) {
                    if actual == items[slot_idx]["value"] {
                        replies[slot_idx]["outcome"] = json!("committed");
                    } else {
                        replies[slot_idx]["outcome"] = json!("unknown");
                    }
                }
            }
            Err(_) => {
                // Leave outcome as "unknown" for dispatched writes.
            }
        }
    }
    Ok(replies)
}
