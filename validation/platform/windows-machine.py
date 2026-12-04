"""Exercise the machine DWORD store from a disposable Windows VM desktop after separate provisioning."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable-vm', required=True, action='store_true')
    parser.add_argument('release', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    require(sys.platform == 'win32', 'requires a dedicated Windows guest')
    groups = subprocess.check_output([Path(os.environ['SystemRoot']) / 'System32/whoami.exe', '/groups'])
    require(b'S-1-16-8192' in groups, 'start from the medium-integrity desktop, not administrative SSH')
    release = args.release.resolve(strict=True)
    installed = Path(r'C:\SituProtected\bin\situ-elevation-worker.exe')
    require(hashlib.sha256(installed.read_bytes()).digest() == hashlib.sha256((release / installed.name).read_bytes()).digest(), 'worker mismatch')
    out = args.output.resolve()
    require(out.is_relative_to(Path.home().resolve()) and out.name.startswith('machine-') and out.name.isascii() and all(c.isalnum() or c == '-' for c in out.name), 'invalid fixture output path')
    out.mkdir(exist_ok=False)
    app = out / 'repo/app'
    app.mkdir(parents=True)
    (app.parent / 'situ.toml').write_text("repo_id='machine-acceptance'\n[units]\napp='app'\n")
    state = out / 'state'
    ledger = state / 'situ/repos/machine-acceptance.json'
    cli = [release / 'situ.exe', '--repo', app.parent, '--state-dir', state, '--json']
    previous = None
    for n in (41, 42):
        (app / 'unit.toml').write_text(f"[unit]\nname='app'\n[[stores]]\nname='prefs'\nstore='win-reg'\non_remove='abandon'\n[stores.params]\npath='HKLM\\SOFTWARE\\SituManagedData'\n[stores.values]\n'{out.name}'={{type='reg_dword',value={n}}}\n")
        before = ledger.read_bytes() if ledger.exists() else None
        plan = subprocess.run(cli + ['plan'], check=True, stdout=subprocess.PIPE, timeout=30)
        (out / f'{n}.plan.json').write_bytes(plan.stdout)
        require((ledger.read_bytes() if ledger.exists() else None) == before, 'plan changed ledger')
        report = json.loads(plan.stdout)
        require(b'needs_elevation_read' in plan.stdout and report['plan_digest'], 'missing approval boundary')
        print(f'Review the UAC worker path: {installed}. Approved value: {out.name} = {n}', flush=True)
        result = subprocess.run(cli + ['--json-events', 'apply', '--expect-plan', report['plan_digest']], capture_output=True, timeout=240)
        (out / f'{n}.apply.ndjson').write_bytes(result.stdout)
        (out / f'{n}.apply.stderr').write_bytes(result.stderr)
        result.check_returncode()
        states = list(json.loads(ledger.read_bytes())['stores'].values())
        require(len(states) == 1 and states[0]['base'] and not states[0].get('intent') and states[0]['base'] != previous, 'unverified store baseline')
        previous = states[0]['base']
    print(f'Ledger advanced twice. Independently verify {out.name} is REG_DWORD 42 in the 64-bit machine key.')


if __name__ == '__main__':
    main()
