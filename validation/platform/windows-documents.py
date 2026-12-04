"""Exercise elevated private JSON, JSONC, TOML and marked block edits from a disposable Windows VM desktop."""
import argparse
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
    require(
        root.is_relative_to(Path.home().resolve())
        and root.name.startswith('docs-')
        and root.name.isascii()
        and all(c.isalnum() or c == '-' for c in root.name),
        'unsafe fixture name or location',
    )
    root.mkdir(exist_ok=False)
    repo = root / 'repo'
    state = root / 'state'
    app = repo / 'app'
    app.mkdir(parents=True)
    lock = root / 'app.lock'
    lock.write_text('')

    managed = Path(r'C:\SituProtected\managed')
    targets = {
        'json': managed / f'{root.name}.json',
        'jsonc': managed / f'{root.name}.jsonc',
        'toml': managed / f'{root.name}.toml',
        'block': managed / f'{root.name}.txt',
    }
    for t in targets.values():
        require(os.path.lexists(t), f'pre-provisioned private document missing: {t}')

    (repo / 'situ.toml').write_text("repo_id='docs-acceptance'\n[units]\napp='app'\n")
    (app / 'unit.toml').write_text(
        "[unit]\nname='app'\n"
        f"[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='json'\ntarget='{targets['json']}'\nlock_strategy={{file='{lock}'}}\nset={{owned=7}}\n"
        f"[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='jsonc'\ntarget='{targets['jsonc']}'\nlock_strategy={{file='{lock}'}}\nset={{owned=7}}\n"
        f"[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='toml'\ntarget='{targets['toml']}'\nlock_strategy={{file='{lock}'}}\nset={{owned=7}}\n"
        f"[[resources]]\ntype='block'\nelevate=true\ndirection='one_way'\ntarget='{targets['block']}'\nlock_strategy={{file='{lock}'}}\nmarker='owned'\ncontent='first'\non_remove='prune'\n"
    )
    cli = [binary, '--repo', repo, '--state-dir', state, '--json']
    ledger = state / 'situ/repos/docs-acceptance.json'

    plan = subprocess.run(cli + ['plan'], stdout=subprocess.PIPE, timeout=30, check=True)
    (root / 'apply.plan.json').write_bytes(plan.stdout)
    require(not ledger.exists(), 'planning changed the ledger')
    report = json.loads(plan.stdout)
    require(report.get('plan_digest'), 'missing plan_digest')
    print(f'Applying private JSON, JSONC, TOML and block edits under {managed}; review UAC worker path before approving.', flush=True)
    result = subprocess.run(
        cli + ['--json-events', 'apply', '--expect-plan', report['plan_digest']],
        capture_output=True,
        timeout=240,
    )
    (root / 'apply.ndjson').write_bytes(result.stdout)
    (root / 'apply.stderr').write_bytes(result.stderr)
    result.check_returncode()

    shared = json.loads(ledger.read_bytes())['shared']
    require(len(shared) == 4, f'expected 4 shared document baselines, got {len(shared)}')
    for entry in shared.values():
        atoms = entry['atoms']
        require(atoms and all(a.get('base') for a in atoms.values()), 'missing shared document baseline')
    print('Applied all 4 private document formats in one restricted session. Independently verify contents and protected DACLs.')
    print('Retained fixture:', root)


if __name__ == '__main__':
    main()
