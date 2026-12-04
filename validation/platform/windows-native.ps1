# Run in a disposable Windows VM's non-admin VS Developer PowerShell.
# Rust MSVC toolchain, C++ build tools and Python 3 must already be available.
# .\validation\platform\windows-native.ps1 -DisposableVM -Output C:\Temp\situ-result
param([Parameter(Mandatory=$true)][string]$Output, [switch]$DisposableVM)
$ErrorActionPreference = 'Stop'
if (![Environment]::Is64BitOperatingSystem -or !$DisposableVM) { throw 'Requires a disposable 64-bit Windows VM' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ((New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as an unelevated disposable account' }
$oldPath = $env:PATH
try {
    # Bypass rustup shims because the fixture gives build and test a new USERPROFILE.
    $rustc = rustup which rustc
    if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve installed Rust toolchain' }
    $env:PATH = "$(Split-Path -Parent $rustc);$oldPath"
    if (-not ((& $rustc -vV) -match '^host: .*windows-msvc$')) { throw 'Requires native MSVC Rust toolchain' }
    Get-Command cl.exe,link.exe,python.exe -ErrorAction Stop | Out-Null
    python.exe "$PSScriptRoot\accept.py" $Output --disposable-native
    if ($LASTEXITCODE -ne 0) { throw "Native acceptance failed ($LASTEXITCODE)" }

    # No triggers, no elevated principal and no task execution. Inspect the
    # scheduler independently of the CLI after registration and withdrawal.
    $binary = (Resolve-Path (Join-Path $Output 'situ.exe')).Path
    $id = 'acceptance-' + [guid]::NewGuid().ToString('N')
    $tmp = Join-Path ([IO.Path]::GetTempPath()) $id
    $repo = Join-Path $tmp 'repo'
    $app = Join-Path $repo 'app'
    $state = Join-Path $tmp 'state'
    $null = New-Item -Type Directory -Path $app -Force
    $xml = Join-Path $app 'fixture.xml'
    $manifest = Join-Path $app 'unit.toml'
    $enc = [Text.UTF8Encoding]::new($false)
    $svc = New-Object -ComObject 'Schedule.Service'
    $svc.Connect()
    $folder = '\situ\' + $id
    $uri = $folder + '\noop'
    function Missing($e) {
        $x = $e.Exception
        while ($x) { if ($x.HResult -in @(-2147024894,-2147024893)) { return $true }; $x = $x.InnerException }
        return $false
    }
    function Find-Task {
        try { return $svc.GetFolder($folder).GetTask('noop') } catch { if (!(Missing $_)) { throw } }
    }
    function Apply-Fixture([int]$expected) {
        $result = & $binary --repo $repo --state-dir $state --json apply
        if ($LASTEXITCODE -ne $expected) { throw "Task fixture: expected $expected, got ${LASTEXITCODE}: $result" }
    }
    $ownNamespace = $false
    try {
        try { $null = $svc.GetFolder($folder); throw 'Existing fixture folder' } catch { if (!(Missing $_)) { throw } }
        $ownNamespace = $true
        $spec = $svc.NewTask(0)
        $spec.Principal.UserId = $identity.User.Value
        $spec.Principal.LogonType = 3
        $spec.Principal.RunLevel = 0
        $spec.Actions.Create(0).Path = Join-Path ([Environment]::SystemDirectory) 'whoami.exe'
        $spec.RegistrationInfo.URI = $uri + '-wrong'
        [IO.File]::WriteAllText($xml,$spec.XmlText,$enc)
        [IO.File]::WriteAllText((Join-Path $repo 'situ.toml'),"repo_id='$id'`n[units]`napp='app'`n",$enc)
        $header = "[unit]`nname='app'`n"
        $body = "[[effects]]`nname='schedule'`neffector='win-task'`non_remove='prune'`n[effects.params]`nname='noop'`npath='${xml}'`n"
        [IO.File]::WriteAllText($manifest,$header+$body,$enc)
        Apply-Fixture 3
        if (Find-Task) { throw 'Wrong-URI definition registered' }
        $spec.RegistrationInfo.URI = $uri
        # Serialize to UTF-8 bytes with an explicit encoding declaration. The COM
        # boundary must accept these bytes without claiming the BSTR is UTF-8.
        $document = [xml]$spec.XmlText
        $settings = [Xml.XmlWriterSettings]::new()
        $settings.Encoding = $enc
        $writer = [Xml.XmlWriter]::Create($xml,$settings)
        try { $document.Save($writer) } finally { $writer.Dispose() }
        Apply-Fixture 0
        $task = Find-Task
        if (!$task -or $task.Path -cne $uri -or $task.Definition.Principal.RunLevel -ne 0) { throw 'Owned unelevated task missing' }
        [IO.File]::WriteAllText($manifest,$header,$enc)
        $spec.RegistrationInfo.URI = $uri + '-wrong'
        [IO.File]::WriteAllText($xml,$spec.XmlText,$enc)
        Apply-Fixture 3
        if (!(Find-Task)) { throw 'Foreign-anchor withdrawal removed registered task' }
        $spec.RegistrationInfo.URI = $uri
        $document = [xml]$spec.XmlText
        $writer = [Xml.XmlWriter]::Create($xml,$settings)
        try { $document.Save($writer) } finally { $writer.Dispose() }
        Apply-Fixture 0
        if (Find-Task) { throw 'Withdrawal left task registered' }
    } finally {
        if ($ownNamespace) {
            $task = Find-Task
            if ($task -and $task.Definition.RegistrationInfo.URI -ceq $uri -and $task.Path -ceq $uri) {
                $svc.GetFolder($folder).DeleteTask('noop',0)
            }
            try { $svc.GetFolder('\situ').DeleteFolder($id,0) } catch { if (!(Missing $_)) { throw } }
        }
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
} finally {
    $env:PATH = $oldPath
}
