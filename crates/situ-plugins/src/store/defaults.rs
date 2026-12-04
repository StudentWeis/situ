use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use plist::Value as P;

const ACCESS: &str = r#"ObjC.import('Foundation')
function run(){
 const env=$.NSProcessInfo.processInfo.environment
 const get=k=>env.objectForKey(k)
 const domain=get('SITU_DOMAIN'), key=get('SITU_KEY'), mode=ObjC.unwrap(get('SITU_MODE'))
 const prefs=$.NSUserDefaults.alloc.initWithSuiteName(domain)
 if(mode==='set'){
   const bytes=$.NSData.alloc.initWithBase64EncodedStringOptions(get('SITU_B64'),0)
   const value=$.NSPropertyListSerialization.propertyListWithDataOptionsFormatError(bytes,0,null,null)
   if(!value || value.isNil()) throw Error('plist')
   prefs.setObjectForKey(value,key)
 }else if(mode==='unset'){prefs.removeObjectForKey(key)}
 if(!prefs.synchronize)throw Error('synchronize')
 const dict=prefs.persistentDomainForName(domain)
 if(!dict || dict.isNil())return '-'
 const value=dict.objectForKey(key)
 if(!value || value.isNil())return '-'
 const bytes=$.NSPropertyListSerialization.dataWithPropertyListFormatOptionsError(value,200,0,null)
 return ObjC.unwrap(bytes.base64EncodedStringWithOptions(0))
}"#;
fn pack(v: &V) -> Result<P> {
    let x = &v["value"];
    Ok(match field(v, "type")? {
        "bool" => P::Boolean(x.as_bool().context("E_STORE_TYPE")?),
        "int" => P::Integer(x.as_i64().context("E_STORE_TYPE")?.into()),
        "float" => P::Real(x.as_f64().context("E_STORE_TYPE")?),
        "string" => P::String(x.as_str().context("E_STORE_TYPE")?.into()),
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
pub(super) fn access(loc: &str, key: &str, v: Option<&V>) -> Result<V> {
    let mut c = Command::new("/usr/bin/osascript");
    c.args(["-l", "JavaScript", "-e", ACCESS])
        .env("SITU_DOMAIN", loc)
        .env("SITU_KEY", key)
        .env_remove("SITU_B64");
    let mode = match v {
        None => "read",
        Some(V::Null) => "unset",
        Some(v) => {
            let mut b = Vec::new();
            pack(v)?.to_writer_binary(&mut b)?;
            c.env("SITU_B64", STANDARD.encode(b));
            "set"
        }
    };
    c.env("SITU_MODE", mode);
    let o = run(c, 10000)?;
    ensure!(o.status.success(), "E_DEFAULTS_ACCESS");
    let s = std::str::from_utf8(&o.stdout)?.trim();
    if s == "-" {
        return Ok(V::Null);
    }
    unpack(P::from_reader(std::io::Cursor::new(STANDARD.decode(s)?))?)
}
