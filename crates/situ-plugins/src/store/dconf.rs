use super::*;
/// GLib parses and prints the native GVariant (no guesses from CLI display text).
/// A dconf client and Python GI's standard GLib binding suffice; no DConf typelib.
const ACCESS: &str = r#"import os,json,subprocess
from gi.repository import GLib
k=os.environ['SITU_KEY']
def call(*args):
    return subprocess.run(['/usr/bin/dconf',*args],check=True,stdout=subprocess.PIPE).stdout.decode('utf-8')
if 'SITU_VALUE' in os.environ:
    v=json.loads(os.environ['SITU_VALUE'])
    if v is None: call('reset',k)
    else:
        x=v['value']
        arg=GLib.Variant.parse(GLib.VariantType.new(x['signature']),x['text'],None,None)
        text=arg.print_(True)
        if x['text']!=text: raise ValueError('canonical GVariant text required')
        call('write',k,text)
text=call('read',k).strip()
v=GLib.Variant.parse(None,text,None,None) if text else None
print(json.dumps(None if v is None else {'type':'gvariant','value':{'signature':v.get_type_string(),'text':v.print_(True)}}))"#;
pub(super) fn access(loc: &str, key: &str, v: Option<&V>) -> Result<V> {
    let mut c = Command::new("/usr/bin/python3");
    c.args(["-I", "-c", ACCESS])
        .env("SITU_KEY", format!("{loc}{key}"))
        .env_remove("SITU_VALUE");
    if let Some(v) = v {
        c.env("SITU_VALUE", v.to_string());
    }
    let o = run(c, 10000)?;
    ensure!(
        o.status.success(),
        "E_DCONF_ACCESS: dconf and python3-gi required"
    );
    Ok(serde_json::from_slice(&o.stdout)?)
}
