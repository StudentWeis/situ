"""Test private-file elevation in a provisioned VM or an explicitly authorized host terminal."""
from contextlib import ExitStack
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import uuid


ROOT = Path('/private/etc/situ')


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--disposable-vm', action='store_true')
    mode.add_argument('--authorized-local-host', action='store_true', help='one explicitly authorized test; refuses an existing /private/etc/situ')
    args = parser.parse_args()
    require(sys.platform == 'darwin' and os.getuid() == os.geteuid() != 0, 'requires a non-root macOS user')
    if args.disposable_vm:
        require(subprocess.check_output(['/usr/sbin/sysctl', '-n', 'kern.hv_vmm_present'], text=True).strip() == '1',
                'requires a disposable macOS guest')
    require(sys.stdin.isatty(), 'run in a terminal for interactive sudo consent')
    release = args.release.resolve(strict=True)
    with ExitStack() as cleanup:
        if args.authorized_local_host:
            require(not os.path.lexists(ROOT), f'refusing existing installation: {ROOT}')
            candidate = release / 'situ-elevation-worker'
            digest = hashlib.sha256(candidate.read_bytes()).digest()
            print(f'Temporary worker: {candidate}\nSHA-256: {digest.hex()}\nTest installation: {ROOT}', flush=True)
            for folder in (ROOT, ROOT / 'bin', ROOT / 'managed'):
                sudo('/bin/mkdir', '-m', '0755', folder)
                cleanup.callback(sudo, '/bin/rmdir', folder)
            installed = ROOT / 'bin/situ-elevation-worker'
            cleanup.callback(sudo, '/bin/rm', '-f', installed)
            sudo('/usr/bin/install', '-o', 'root', '-g', 'wheel', '-m', '0755', candidate, installed)
            require(hashlib.sha256(installed.read_bytes()).digest() == digest, 'installed worker digest mismatch')
        exercise(release, cleanup if args.authorized_local_host else None)
    if args.authorized_local_host:
        require(not os.path.lexists(ROOT), 'test installation remains')
        print('Temporary host installation removed.')


def sudo(*args, data=None):
    return subprocess.run(['/usr/bin/sudo', '--', *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def exercise(release, cleanup):
    worker = ROOT / 'bin/situ-elevation-worker'
    store = ROOT / 'managed'
    for p in (ROOT, worker.parent, store, worker):
        m = p.lstat()
        expected_type = stat.S_ISREG if p == worker else stat.S_ISDIR
        require(expected_type(m.st_mode) and m.st_uid == 0 and not m.st_mode & 0o022,
                f'unsafe or unprovisioned guest installation: {p}')
    require(hashlib.sha256(worker.read_bytes()).digest() ==
            hashlib.sha256((release / worker.name).read_bytes()).digest(), 'worker does not match candidate')

    name = 'accept-' + uuid.uuid4().hex
    target = store / name
    require(not os.path.lexists(target), 'fixture already exists')
    if cleanup is not None:
        cleanup.callback(sudo, '/bin/rm', '-f', target)
    # In VM mode, retain the target on failure. Never remove directories recursively.
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp).resolve() / 'repo'
        state = repo.parent / 'state'
        unit = repo / 'app'
        unit.mkdir(parents=True)
        (repo / 'situ.toml').write_text("repo_id='elevation-test'\n[units]\napp='app'\n")
        (unit / 'unit.toml').write_text(f"[unit]\nname='app'\n[[resources]]\ntype='file'\nelevate=true\nprivate=true\nsource='value'\ntarget='{target}'\n")
        source = unit / 'value'
        cli = [release / 'situ', '--repo', repo, '--state-dir', state, '--json']

        def invoke(*args, allowed=(0,)):
            result = subprocess.run(cli + list(args), stdout=subprocess.PIPE, timeout=180)
            require(result.returncode in allowed, f'{args}: {result.returncode}: {result.stdout!r}')
            return json.loads(result.stdout)

        def baseline():
            ledger = json.loads((state / 'situ/repos/elevation-test.json').read_bytes())
            return ledger['files'][str(target)]['base']

        previous = None
        for value in (b'first', b'second'):
            source.write_bytes(value)
            plan = invoke('plan')['plan_digest']
            if previous is None:
                require(not os.path.lexists(target) and not state.exists(), 'plan changed the fixture')
            invoke('apply', '--expect-plan', plan)
            m = target.lstat()
            require(stat.S_ISREG(m.st_mode) and stat.S_IMODE(m.st_mode) == 0o600 and
                    m.st_uid == 0 and m.st_nlink == 1, 'incorrect private file metadata')
            require(sudo('/bin/cat', target) == value, 'incorrect private file contents')
            current = baseline()
            require(current and current != previous, 'ledger baseline did not advance')
            print('Verified private creation.' if previous is None else 'Verified private replacement.', flush=True)
            previous = current
        source.write_bytes(b'third')
        plan = invoke('plan')['plan_digest']
        sudo('/usr/bin/tee', target, data=b'external edit')
        invoke('apply', '--expect-plan', plan, allowed=(3,))
        require(sudo('/bin/cat', target) == b'external edit' and baseline() == previous,
                'stale preimage changed target or ledger')
        if cleanup is None:
            sudo('/bin/rm', target)
    exercise_documents(release, store, cleanup)
    print('Verified macOS private file and document create, update, prune and stale-preimage refusal.')


def exercise_documents(release, store, cleanup):
    import tomllib

    suffix = uuid.uuid4().hex
    json_target = store / f'doc-{suffix}.json'
    jsonc_target = store / f'doc-{suffix}.jsonc'
    toml_target = store / f'doc-{suffix}.toml'
    block_target = store / f'doc-{suffix}.txt'
    targets = (json_target, jsonc_target, toml_target, block_target)
    for target in targets:
        require(not os.path.lexists(target), f'fixture already exists: {target}')
        if cleanup is not None:
            cleanup.callback(sudo, '/bin/rm', '-f', target)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        repo = root / 'repo'
        state = root / 'state'
        unit = repo / 'app'
        unit.mkdir(parents=True)
        lock = root / 'app.lock'
        lock.touch(mode=0o600)
        staging = root / 'staging'
        (repo / 'situ.toml').write_text("repo_id='elevation-docs'\n[units]\napp='app'\n")
        cli = [release / 'situ', '--repo', repo, '--state-dir', state, '--json']

        def install_private(target, content):
            staging.write_bytes(content)
            sudo('/usr/bin/install', '-o', 'root', '-g', 'wheel', '-m', '0600', staging, target)

        def invoke(*args, allowed=(0,)):
            result = subprocess.run(cli + list(args), stdout=subprocess.PIPE, timeout=180)
            require(result.returncode in allowed, f'{args}: {result.returncode}: {result.stdout!r}')
            return json.loads(result.stdout)

        def write_manifest(val, block_body):
            (unit / 'unit.toml').write_text(
                "[unit]\nname='app'\n"
                f"[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='json'\ntarget='{json_target}'\nlock_strategy={{file='{lock}'}}\nset={{owned={val}}}\n"
                f"[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='jsonc'\ntarget='{jsonc_target}'\nlock_strategy={{file='{lock}'}}\nset={{owned={val}}}\n"
                f"[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='toml'\ntarget='{toml_target}'\nlock_strategy={{file='{lock}'}}\nset={{owned={val}}}\n"
                f"[[resources]]\ntype='block'\nelevate=true\ndirection='one_way'\ntarget='{block_target}'\nlock_strategy={{file='{lock}'}}\nmarker='owned'\ncontent='{block_body}'\non_remove='prune'\n"
            )

        outside = b'\xef\xbb\xbfoutside\r\n'
        install_private(json_target, b'{"external":1}\n')
        install_private(jsonc_target, b'{\n// keep-note\n"external": 1,\n}\n')
        install_private(toml_target, b'# keep-note\nexternal = 1\n')
        install_private(block_target, outside)

        try:
            write_manifest(7, 'first')
            plan = invoke('plan')['plan_digest']
            require(not state.exists(), 'document plan created state')
            # External edits to unrelated fields/text must be preserved.
            install_private(json_target, b'{"external":2}\n')
            install_private(jsonc_target, b'{\n// keep-note\n"external": 2,\n}\n')
            install_private(toml_target, b'# keep-note\nexternal = 2\n')
            install_private(block_target, outside + b'extra\r\n')
            invoke('apply', '--expect-plan', plan)

            require(json.loads(sudo('/bin/cat', json_target)) == {'external': 2, 'owned': 7}, 'private JSON patch mismatch')
            jsonc_raw = sudo('/bin/cat', jsonc_target)
            jsonc_clean = '\n'.join(
                line for line in jsonc_raw.decode().splitlines() if not line.strip().startswith('//')
            ).replace(',\n}', '\n}')
            require(b'// keep-note' in jsonc_raw and json.loads(jsonc_clean) == {'external': 2, 'owned': 7}, 'private JSONC patch mismatch')
            toml_raw = sudo('/bin/cat', toml_target)
            require(b'# keep-note' in toml_raw and tomllib.loads(toml_raw.decode()) == {'external': 2, 'owned': 7}, 'private TOML patch mismatch')
            expected_block = outside + b'extra\r\n# >>> owned\r\nfirst\r\n# <<< owned\r\n'
            require(sudo('/bin/cat', block_target) == expected_block, 'private block mismatch')
            for target in targets:
                m = target.lstat()
                require(stat.S_ISREG(m.st_mode) and stat.S_IMODE(m.st_mode) == 0o600 and m.st_uid == 0 and m.st_nlink == 1,
                        f'incorrect private document metadata: {target}')
            print('Verified private JSON, JSONC, TOML and block edits in one restricted session.', flush=True)

            # Stale preimage refusal on managed JSON field must leave external edit intact.
            write_manifest(9, 'second')
            plan = invoke('plan')['plan_digest']
            install_private(json_target, b'{"external":3,"owned":10}\n')
            invoke('apply', '--expect-plan', plan, allowed=(1, 3))
            require(json.loads(sudo('/bin/cat', json_target)) == {'external': 3, 'owned': 10},
                    'stale private JSON preimage modified target')
            print('Verified stale private document refusal.', flush=True)
        finally:
            if cleanup is None:
                for target in targets:
                    if os.path.lexists(target):
                        sudo('/bin/rm', '-f', target)


if __name__ == '__main__':
    main()
