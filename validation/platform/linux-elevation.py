"""Native consent/receipt check for the disposable, no-mount linux-lima.sh guest only."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile


def main():
    tag = Path('/run/situ-acceptance-vm')
    if sys.platform != 'linux' or os.getuid() == 0 or not tag.is_file() or tag.stat().st_uid != 0 or tag.stat().st_mode & 0o022:
        raise RuntimeError('requires disposable VM marker and non-root test account')
    subprocess.run(['systemd-detect-virt', '--vm'], check=True)
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    if not mounts or any(line.split(' - ')[1].split()[0] in ('virtiofs', '9p') for line in mounts):
        raise RuntimeError('refusing shared mounts')
    release = Path(sys.argv[1]).resolve(strict=True)
    helper = Path('/usr/bin/situ-elevation-worker')
    root = Path('/etc/situ')
    if os.path.lexists(helper) or os.path.lexists(root):
        raise RuntimeError('refusing existing installation')
    def sudo(*cmd):
        return subprocess.run(['/usr/bin/sudo', '-n', '--', *cmd], check=True, stdout=subprocess.PIPE, timeout=30).stdout
    # No policy modification or setuid installation. Use the test image’s existing consent mechanism.
    sudo('install', '-o', 'root', '-g', 'root', '-m', '0755', release / helper.name, helper)
    try:
        sudo('mkdir', '-m', '0755', root)
        store = root / 'managed'
        sudo('mkdir', '-m', '0755', store)
        target = store / 'example'
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp) / 'repo'
            app = repo / 'app'
            app.mkdir(parents=True)
            (repo / 'situ.toml').write_text("repo_id='elevation-test'\n[units]\napp='app'\n")
            (app / 'unit.toml').write_text(f"[unit]\nname='app'\n[[resources]]\ntype='file'\nelevate=true\nprivate=true\nsource='value'\ntarget='{target}'\n")
            source = app / 'value'
            cli = [release / 'situ', '--repo', repo, '--state-dir', Path(temp) / 'state', '--json']
            def run(*args):
                r = subprocess.run(cli + list(args), capture_output=True, timeout=130)
                if r.returncode:
                    raise RuntimeError(args, r.returncode, r.stdout, r.stderr)
                return json.loads(r.stdout)
            for contents in [b'first', b'second']:
                source.write_bytes(contents)
                plan = run('plan')
                if contents == b'first' and target.exists():
                    raise RuntimeError('read-only plan published a target')
                run('apply', '--expect-plan', plan['plan_digest'])
                meta = target.stat()
                if stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_uid != 0 or sudo('cat', target) != contents:
                    raise RuntimeError('worker did not publish verified private contents')
            run('apply')
            # A non-elevated plan cannot read this root-owned preimage. The
            # worker must still reject a replacement if the target has drifted.
            source.write_bytes(b'third')
            digest = run('plan')['plan_digest']
            other = Path(temp) / 'external-value'
            other.write_bytes(b'changed outside situ')
            sudo('install', '-o', 'root', '-g', 'root', '-m', '0600', other, target)
            rejected = subprocess.run(cli + ['apply', '--expect-plan', digest], capture_output=True, timeout=130)
            if rejected.returncode not in (1, 3) or sudo('cat', target) != other.read_bytes():
                raise RuntimeError('stale privileged replacement did not preserve the external edit')
            print('verified native worker create, replace, inspect and refusal of a stale preimage')
            repo = Path(temp) / 'shared-repo'
            app = repo / 'app'
            app.mkdir(parents=True)
            (repo / 'situ.toml').write_text("repo_id='shared-test'\n[units]\napp='app'\n")
            state = Path(temp) / 'shared-state'
            cli = [release / 'situ', '--repo', repo, '--state-dir', state, '--json']
            lock = Path(temp) / 'app.lock'
            lock.touch(mode=0o600)
            target = store / 'settings.json'
            def external(document):
                other.write_text(json.dumps(document))
                sudo('install', '-o', 'root', '-g', 'root', '-m', '0600', other, target)
            def declare(value):
                (app / 'unit.toml').write_text(f"[unit]\nname='app'\n[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='json'\ntarget='{target}'\nlock_strategy={{file='{lock}'}}\nset={{owned={value}}}\n")
            external({'external': 1})
            declare(7)
            plan = run('plan')['plan_digest']
            if state.exists():
                raise RuntimeError('private field plan created state')
            external({'external': 2})
            run('apply', '--expect-plan', plan)
            def observe():
                return json.loads(sudo('cat', target))
            ledger = state / 'situ/repos/shared-test.json'
            def base():
                atoms = json.loads(ledger.read_bytes())['shared'][str(target)]['atoms']
                return next(iter(atoms.values()))['base']
            first = base()
            if observe() != {'external': 2, 'owned': 7} or not first:
                raise RuntimeError('private field create lost state')
            inode = target.stat().st_ino
            run('apply')
            if target.stat().st_ino != inode:
                raise RuntimeError('already converged document was republished')
            declare(8)
            run('apply', '--expect-plan', run('plan')['plan_digest'])
            second = base()
            if first == second or observe() != {'external': 2, 'owned': 8}:
                raise RuntimeError('private field update or ledger did not advance')
            declare(9)
            plan = run('plan')['plan_digest']
            external({'external': 3, 'owned': 10})
            rejected = subprocess.run(cli + ['apply', '--expect-plan', plan], capture_output=True, timeout=130)
            if rejected.returncode not in (1, 3) or base() != second or observe() != {'external': 3, 'owned': 10}:
                raise RuntimeError('stale private field changed the document or ledger')
            print('verified private JSON field creation, update, no-op and stale refusal with ledger')
            repo = Path(temp) / 'block-repo'
            app = repo / 'app'
            app.mkdir(parents=True)
            (repo / 'situ.toml').write_text("repo_id='block-test'\n[units]\napp='app'\n")
            state = Path(temp) / 'block-state'
            cli = [release / 'situ', '--repo', repo, '--state-dir', state, '--json']
            target = store / 'notes'
            def put(data):
                other.write_bytes(data)
                sudo('install', '-o', 'root', '-g', 'root', '-m', '0600', other, target)
            def block(body):
                (app / 'unit.toml').write_text(f"[unit]\nname='app'\n[[resources]]\ntype='block'\nelevate=true\ndirection='one_way'\ntarget='{target}'\nlock_strategy={{file='{lock}'}}\nmarker='owned'\ncontent='{body}'\non_remove='prune'\n")
            outside = b'\xef\xbb\xbfoutside\r\n'
            put(outside)
            block('first')
            run('apply', '--expect-plan', run('plan')['plan_digest'])
            expected = outside + b'# >>> owned\r\nfirst\r\n# <<< owned\r\n'
            if sudo('cat', target) != expected:
                raise RuntimeError('private block creation changed outside content')
            block('second')
            plan = run('plan')['plan_digest']
            put(expected + b'external\r\n')
            run('apply', '--expect-plan', plan)
            if sudo('cat', target) != expected.replace(b'first', b'second') + b'external\r\n':
                raise RuntimeError('private block update lost external edit')
            (app / 'unit.toml').write_text("[unit]\nname='app'\n")
            run('apply', '--expect-plan', run('plan')['plan_digest'])
            if sudo('cat', target) != outside + b'external\r\n':
                raise RuntimeError('private block prune changed outside bytes')
            print('verified private block create, replace and prune with preserved BOM and CRLF')
            for fmt, initial, comment in [
                ('jsonc', b'{\n// keep-runtime-note\n"outside": 1,\n}', b'// keep-runtime-note'),
                ('toml', b'# keep-runtime-note\noutside = 1\n', b'# keep-runtime-note'),
            ]:
                target = store / ('prefs.' + fmt)
                put(initial)
                (app / 'unit.toml').write_text(f"[unit]\nname='app'\n[[resources]]\ntype='patch'\nelevate=true\ndirection='one_way'\nformat='{fmt}'\ntarget='{target}'\nlock_strategy={{file='{lock}'}}\nset={{owned=7}}\non_remove='prune'\n")
                plan = run('plan')['plan_digest']
                put(initial.replace(b'1', b'5'))
                run('apply', '--expect-plan', plan)
                data = sudo('cat', target)
                if fmt == 'toml':
                    import tomllib
                    values = tomllib.loads(data.decode())
                else:
                    values = json.loads(data.replace(comment, b'').replace(b',\n}', b'\n}'))
                if comment not in data or values != {'outside': 5, 'owned': 7}:
                    raise RuntimeError(f'{fmt}: managed update changed comments or unrelated fields')
                inode = target.stat().st_ino
                run('apply')
                if target.stat().st_ino != inode or sudo('cat', target) != data:
                    raise RuntimeError(f'{fmt}: no-op changed document')
            print('verified protected JSONC and TOML edits, comments, external drift and no-op identity')
    finally:
        # The fresh VM is destroyed by the caller. Never recursively delete policy roots.
        sudo('rm', '-f', helper)


if __name__ == '__main__':
    main()
