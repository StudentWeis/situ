"""Only for linux-lima.sh's disposable VM, never an existing systemd user session."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid


def run(*args):
    return subprocess.run(args, text=True, capture_output=True, timeout=30)


def main():
    tag = Path('/run/situ-acceptance-vm')
    if not tag.is_file() or tag.stat().st_uid != 0 or run('systemd-detect-virt', '--vm').returncode:
        raise RuntimeError('requires dedicated VM marker and virtualization')
    binary = Path(sys.argv[1]).resolve(strict=True)
    repo_id = 'acceptance-' + uuid.uuid4().hex
    name = repo_id + '.service'
    config = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config'))
    units = config / 'systemd/user'
    units.mkdir(parents=True, exist_ok=True)
    unit = units / name
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / 'repo'
        app = repo / 'app'
        app.mkdir(parents=True)
        (repo / 'situ.toml').write_text(f"repo_id='{repo_id}'\n[units]\napp='app'\n")
        manifest = app / 'unit.toml'
        header = "[unit]\nname='app'\n"
        manifest.write_text(header + f"[[effects]]\nname='activate'\neffector='systemd-user'\non_remove='prune'\n[effects.params]\nname='{name}'\npath='{unit}'\n")
        cli = [binary, '--repo', repo, '--state-dir', Path(tmp) / 'state', '--json']
        text = '[Unit]\nDescription=Disposable acceptance\nX-Situ-Origin={}\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\nRemainAfterExit=yes\n'
        with unit.open('x') as f:
            f.write(text.format('not-the-owner'))
        try:
            run('systemctl', '--user', 'daemon-reload').check_returncode()
            r = run(*cli, 'trust')
            if r.returncode:
                raise RuntimeError(r.stdout, r.stderr)
            blocked = run(*cli, 'apply')
            codes = {i.get('code') for i in json.loads(blocked.stdout)['items']}
            if blocked.returncode != 3 or not codes.intersection({'E_SERVICE_ANCHOR', 'E_PLUGIN_CALL'}):
                raise RuntimeError('wrong-origin service did not block as expected', blocked.stdout)
            state = ['systemctl', '--user', 'show', '--property=ActiveState', '--value', name]
            if run(*state).stdout.strip() != 'inactive':
                raise RuntimeError('wrong-origin service did not stay inactive')
            unit.write_text(text.format(repo_id))
            run('systemctl', '--user', 'daemon-reload').check_returncode()
            r = run(*cli, 'apply')
            active = run(*state).stdout.strip()
            if r.returncode or active != 'active':
                raise RuntimeError('owned service failed to converge', active, r.stdout, r.stderr)
            manifest.write_text(header)
            unit.write_text(text.format('not-the-owner'))
            run('systemctl', '--user', 'daemon-reload').check_returncode()
            foreign_prune = run(*cli, 'apply')
            if foreign_prune.returncode != 3 or run(*state).stdout.strip() != 'active':
                raise RuntimeError('foreign-origin service was stopped or did not block cleanup', foreign_prune.stdout, foreign_prune.stderr)
            unit.write_text(text.format(repo_id))
            run('systemctl', '--user', 'daemon-reload').check_returncode()
            pruned = run(*cli, 'apply')
            if pruned.returncode or run(*state).stdout.strip() != 'inactive':
                raise RuntimeError('owned service failed to withdraw on prune', pruned.stdout, pruned.stderr)
        finally:
            try:
                run('systemctl', '--user', 'stop', name).check_returncode()
            finally:
                unit.unlink()
                run('systemctl', '--user', 'daemon-reload').check_returncode()


if __name__ == '__main__':
    main()
