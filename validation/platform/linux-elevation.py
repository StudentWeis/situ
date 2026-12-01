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
    finally:
        # The fresh VM is destroyed by the caller. Never recursively delete policy roots.
        sudo('rm', '-f', helper)


if __name__ == '__main__':
    main()
