"""Exercise a mixed private/ordinary plan from a disposable Windows VM desktop."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disposable-vm', action='store_true', required=True)
    parser.add_argument('binary', type=Path)
    parser.add_argument('output', type=Path, help='unused directory under the guest user profile')
    args = parser.parse_args()
    require(sys.platform == 'win32', 'requires a Windows guest')
    system = Path(os.environ['SystemRoot']) / 'System32'
    groups = subprocess.check_output([system / 'whoami.exe', '/groups'])
    require(b'S-1-16-8192' in groups, 'requires a medium-integrity desktop; do not run as administrator')
    binary = args.binary.resolve(strict=True)
    root = args.output.resolve()
    require(root.is_relative_to(Path.home().resolve()) and root.name.startswith('mixed-') and
            root.name.isascii() and all(c.isalnum() or c == '-' for c in root.name), 'unsafe fixture name or location')
    root.mkdir(exist_ok=False)
    repo = root / 'repo'
    state = root / 'state'
    app = repo / 'app'
    app.mkdir(parents=True)
    private = Path(r'C:\SituProtected\managed') / root.name
    ordinary = root / 'ordinary.txt'
    require(not os.path.lexists(private), 'protected fixture already exists')
    (repo / 'situ.toml').write_text("repo_id='mixed-acceptance'\n[units]\napp='app'\n")
    manifest = "[unit]\nname='app'\n"
    for name, target, flags in [('private', private, 'private=true\nelevate=true\n'), ('ordinary', ordinary, '')]:
        manifest += f"[[resources]]\ntype='file'\nsource='{name}'\ntarget='{target}'\n{flags}"
    (app / 'unit.toml').write_text(manifest)
    cli = [binary, '--repo', repo, '--state-dir', state, '--json']
    ledger = state / 'situ/repos/mixed-acceptance.json'
    for phase in ('create', 'replace'):
        expected = {name: f'{root.name}:{phase}:{name}'.encode() for name in ('private', 'ordinary')}
        for name, data in expected.items():
            (app / name).write_bytes(data)
        before = ledger.read_bytes() if ledger.exists() else None
        plan = subprocess.run(cli + ['plan'], stdout=subprocess.PIPE, timeout=30, check=True)
        (root / f'{phase}.plan.json').write_bytes(plan.stdout)
        rows = json.loads(plan.stdout)
        observed = {Path(r['target'].removeprefix('\\\\?\\')): r['action'] for r in rows['files']}
        require(observed == {ordinary: 'publish', private: 'replace_privileged' if phase == 'replace' else 'publish'},
                f'unexpected {phase} plan: {observed}')
        require((ledger.read_bytes() if ledger.exists() else None) == before, 'planning changed the ledger')
        print(f'{phase}: {private} and {ordinary}; review the UAC worker path before approving.', flush=True)
        apply = subprocess.run(cli + ['apply', '--expect-plan', rows['plan_digest']], stdout=subprocess.PIPE, timeout=180)
        (root / f'{phase}.apply.json').write_bytes(apply.stdout)
        apply.check_returncode()
        require(ordinary.read_bytes() == expected['ordinary'], 'ordinary file did not converge')
        receipt = json.loads(ledger.read_bytes())['files']
        bases = {Path(k.removeprefix('\\\\?\\')): v['base'] for k, v in receipt.items()}
        require(set(bases) == {ordinary, private} and all(bases.values()), 'missing file baselines')
        if before is not None:
            old = json.loads(before)['files']
            require(all(receipt[k]['base'] != v['base'] for k, v in old.items()), 'replacement did not advance both baselines')
    # The medium token cannot read the private file. Independently compare it as
    # an observer, never by rerunning apply under an administrator token.
    print('Expected final protected SHA-256:', hashlib.sha256(expected['private']).hexdigest())
    print('Retained fixture:', root)


if __name__ == '__main__':
    main()
