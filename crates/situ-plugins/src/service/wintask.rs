use super::*;
const TASK: &str = r#"$ErrorActionPreference='Stop'
$svc=New-Object -ComObject 'Schedule.Service';$svc.Connect()
$parent='\situ\'+$env:SITU_ORIGIN;$uri=$parent+'\'+$env:SITU_NAME
$desired=$svc.NewTask(0);$desired.XmlText=$env:SITU_XML
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
function Check-Principal($def){
  $p=$def.Principal
  if ($p.RunLevel -ne 0 -or $p.LogonType -ne 3 -or !$p.UserId -or $p.GroupId){throw 'principal'}
  $id=if($p.UserId.StartsWith('S-1-')){[Security.Principal.SecurityIdentifier]::new($p.UserId)}else{[Security.Principal.NTAccount]::new($p.UserId).Translate([Security.Principal.SecurityIdentifier])}
  if($id.Value -ne $sid.Value){throw 'principal'}
}
function Check-Anchor($def){if($def.RegistrationInfo.URI -cne $uri){throw 'anchor'};Check-Principal $def}
function Missing($e){$x=$e.Exception;while($x){if($x.HResult -in @(-2147024894,-2147024893)){return $true};$x=$x.InnerException};return $false}
Check-Anchor $desired
$dir=$null;$task=$null
try{$dir=$svc.GetFolder($parent)}catch{if(!(Missing $_)){throw}}
if($dir){try{$task=$dir.GetTask($env:SITU_NAME)}catch{if(!(Missing $_)){throw}}}
if($task){if($task.Path -cne $uri){throw 'path'};Check-Anchor $task.Definition}
$equal=$task -and ($task.Definition.XmlText -ceq $desired.XmlText)
if($env:SITU_METHOD -eq 'inspect'){if($equal){'ok'}else{'pending'};exit}
if($env:SITU_METHOD -eq 'cleanup'){if($task){$dir.DeleteTask($env:SITU_NAME,0)};exit}
if($equal){exit}
if(!$dir){
  try{$root=$svc.GetFolder('\situ')}catch{if(!(Missing $_)){throw};$root=$svc.GetFolder('\').CreateFolder('situ')}
  $dir=$root.CreateFolder($env:SITU_ORIGIN)
}
$flags=if($task){4}else{2};$null=$dir.RegisterTaskDefinition($env:SITU_NAME,$desired,$flags,$sid.Value,$null,3,$null)
"#;
pub(super) fn dispatch(s: &Service<'_>, m: &str) -> Result<V> {
    ensure!(s.path.starts_with(&s.repo), "E_SERVICE_ANCHOR");
    let xml = fs::read_to_string(&s.path)?;
    let doc = roxmltree::Document::parse(&xml).context("E_TASK_XML")?;
    ensure!(
        doc.root_element().has_tag_name((
            "http://schemas.microsoft.com/windows/2004/02/mit/task",
            "Task"
        )),
        "E_TASK_XML"
    );
    let uri = format!(r"\situ\{}\{}", s.origin, s.name);
    let entries: Vec<_> = doc
        .root_element()
        .children()
        .filter(|n| n.tag_name().name() == "RegistrationInfo")
        .flat_map(|n| n.children())
        .filter(|n| n.tag_name().name() == "URI")
        .map(|n| n.text())
        .collect();
    ensure!(entries == [Some(uri.as_str())], "E_SERVICE_ANCHOR");
    let mut c = situ_pal::system_powershell()?;
    c.args(["-NoProfile", "-NonInteractive", "-Command", TASK])
        .env("SITU_METHOD", m)
        .env("SITU_ORIGIN", s.origin)
        .env("SITU_NAME", s.name)
        // The scheduler receives a Unicode BSTR, not the original UTF-8 byte stream.
        // Keep the validated Task element, not its obsolete byte-encoding declaration.
        .env("SITU_XML", &xml[doc.root_element().range()]);
    let o = run(c, 15000)?;
    ensure!(
        o.status.success(),
        "E_SERVICE_ANCHOR: scheduler operation not confirmed"
    );
    if m != "inspect" {
        return Ok(receipt(true));
    }
    let st = std::str::from_utf8(&o.stdout)?.trim();
    ensure!(matches!(st, "ok" | "pending"), "E_SERVICE_PROBE");
    Ok(status(st))
}
