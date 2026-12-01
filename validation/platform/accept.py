"""Run with Python 3, cargo/rustc on PATH and an unused output directory.

python validation/platform/accept.py OUTPUT
Append --disposable-native only in a disposable login/VM (Linux: dbus-run-session).
Use a direct Rust toolchain bin directory, not a login-specific tool manager shim.
Windows: use a disposable Visual Studio Developer Command Prompt with Python 3.
--build-only TARGET cross-builds without claiming that any tests ran.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def release_fixture(binary, directory, env, native):
    repo, home, state = (directory / p for p in ('repo', 'fixture-home', 'state'))
    unit = repo / 'app'
    unit.mkdir(parents=True)
    home.mkdir()
    (repo / 'situ.toml').write_text("repo_id='acceptance'\n[units]\napp='app'\n")
    declaration = "[unit]\nname='app'\n"

    def cli(*args, isolated=True, code=0):
        cmd = [binary, '--repo', repo, '--state-dir', state, '--json']
        if isolated:
            cmd.extend(['--home', home])
        result = subprocess.run(cmd + list(args), cwd=directory, env=env, capture_output=True)
        require(result.returncode == code, (args, result.returncode, result.stdout, result.stderr))
        return json.loads(result.stdout)

    (unit / 'unit.toml').write_text(declaration + "[[resources]]\ntype='file'\nsource='src'\ntarget='${home}/config'\n")
    (unit / 'src').write_bytes(b'first\n')
    digest = cli('plan')['plan_digest']
    require(not state.exists(), 'plan created state')
    (unit / 'src').write_bytes(b'second\n')
    cli('apply', '--expect-plan', digest, code=3)
    target = home / 'config'
    require(not target.exists(), 'stale plan wrote the target')
    cli('apply')
    require(target.read_bytes() == b'second\n', 'release did not install source bytes')
    target.write_bytes(b'local edit')
    cli('apply', code=3)
    require(target.read_bytes() == b'local edit', 'apply overwrote drift')
    if not native:
        return

    # Use a fresh repo identity and state, distinct from the isolated file fixture.
    state = directory / 'native-state'
    suffix = uuid.uuid4().hex
    (repo / 'situ.toml').write_text(f"repo_id='fixture-{suffix}'\n[units]\napp='app'\n")
    if sys.platform == 'win32':
        import winreg
        subkey = 'Software\\SituAcceptance-' + suffix
        plugin, param, loc, value = 'win-reg', 'path', 'HKCU\\' + subkey, "type='reg_dword',value=42"

        def observe():
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
                    return winreg.QueryValueEx(key, 'answer')
            except FileNotFoundError:
                return None

        expected = (42, winreg.REG_DWORD)
    elif sys.platform == 'linux':
        plugin, param, loc = 'dconf', 'path', '/org/situ/acceptance/' + suffix + '/'
        value = "type='gvariant',value={signature='i',text='42'}"

        def observe():
            return subprocess.check_output(['dconf', 'read', loc + 'answer'], env=env).strip() or None

        expected = b'42'
    elif sys.platform == 'darwin':
        import plistlib
        plugin, param, loc = 'macos-defaults', 'domain', 'org.situ.acceptance.' + suffix
        value = "type='int',value=42"

        def observe():
            result = subprocess.run(['/usr/bin/defaults', 'export', loc, '-'], env=env, capture_output=True)
            if result.returncode == 1 and loc.encode() in result.stderr:
                return None
            result.check_returncode()
            n = plistlib.loads(result.stdout).get('answer')
            return (type(n), n) if n is not None else None

        expected = (int, 42)
    else:
        raise RuntimeError('unsupported platform')
    (unit / 'unit.toml').write_text(declaration + f"[[stores]]\nname='prefs'\nstore='{plugin}'\n[stores.params]\n{param}='{loc}'\n[stores.values]\nanswer={{{value}}}\n")
    require(observe() is None, 'native fixture address already exists')
    try:
        cli('apply')
        require(observe() is None, '--home leaked into native backend')
        state = directory / 'real-state'
        cli('apply', isolated=False)
        require(observe() == expected, 'native type or value mismatch')
    finally:
        if sys.platform == 'win32':
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey)
            except FileNotFoundError:
                pass
        elif sys.platform == 'linux':
            subprocess.run(['dconf', 'reset', '-f', loc], check=True, env=env)
        elif observe() is not None:
            subprocess.run(['/usr/bin/defaults', 'delete', loc], check=True, env=env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--disposable-native', action='store_true')
    group.add_argument('--build-only', metavar='TARGET')
    args = parser.parse_args()
    output = args.output.resolve()
    require(output != ROOT and ROOT not in output.parents, 'output must be outside source tree')
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='situ-accept-') as tmp:
        work = Path(tmp).resolve()
        keys = 'PATH SystemRoot COMSPEC PATHEXT INCLUDE LIB LIBPATH WindowsSdkDir VCToolsInstallDir SDKROOT MACOSX_DEPLOYMENT_TARGET'
        env = {k: os.environ[k] for k in keys.split() if k in os.environ}
        for key in ('HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TMPDIR', 'TEMP', 'TMP', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME', 'XDG_CACHE_HOME'):
            p = work / key
            p.mkdir()
            env[key] = str(p)
        if args.disposable_native and sys.platform == 'linux':
            env['DBUS_SESSION_BUS_ADDRESS'] = os.environ['DBUS_SESSION_BUS_ADDRESS']
            # The dconf service and its clients must share this disposable profile.
            env['XDG_CONFIG_HOME'] = os.environ['XDG_CONFIG_HOME']
        # Optional caller-provided *disposable* dependency cache; never default to login cargo home.
        env['CARGO_HOME'] = os.environ.get('SITU_ACCEPT_CARGO_HOME', str(work / 'cargo'))
        env['CARGO_TARGET_DIR'] = os.environ.get('SITU_ACCEPT_TARGET_DIR', str(work / 'target'))
        if args.build_only:
            for k in ('CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER', 'CC_x86_64_pc_windows_gnu', 'AR_x86_64_pc_windows_gnu', 'CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS'):
                if k in os.environ:
                    env[k] = os.environ[k]
        def run(*cmd):
            subprocess.run(cmd, check=True, env=env, cwd=ROOT)
        run('rustc', '-vV')
        run('cargo', '-V')
        target = ['--target', args.build_only] if args.build_only else []
        cmd = ['cargo', 'build', '--locked', '--release', '--workspace', '--bins', '--message-format=json-render-diagnostics', *target]
        result = subprocess.run(cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True, check=True)
        bins = {}
        for msg in map(json.loads, result.stdout.splitlines()):
            if msg.get('reason') == 'compiler-artifact' and msg.get('executable') and 'bin' in msg['target']['kind']:
                binary = Path(msg['executable'])
                destination = output / binary.name
                shutil.copy2(binary, destination)
                bins[msg['target']['name']] = destination
                print(destination, hashlib.sha256(destination.read_bytes()).hexdigest(), flush=True)
        artifact = bins['situ']
        if target:
            run('cargo', 'test', '--locked', '--workspace', '--release', '--no-run', *target)
        else:
            release_fixture(artifact, work, env, args.disposable_native)
            run('cargo', 'test', '--locked', '--workspace', '--release', '--no-fail-fast')


if __name__ == '__main__':
    main()
