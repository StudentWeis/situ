"""Run in a dedicated macOS VM's disposable GUI session, never on the host."""
import argparse
import json
import os
from pathlib import Path
import plistlib
import pwd
import subprocess
import sys
import tempfile
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--disposable-vm', action='store_true', required=True)
    args = parser.parse_args()
    if sys.platform != 'darwin' or os.getuid() == 0 or subprocess.check_output(['/usr/sbin/sysctl', '-n', 'kern.hv_vmm_present'], text=True).strip() != '1':
        raise RuntimeError('requires a disposable macOS VM and non-root GUI user')
    home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
    if Path.home().resolve(strict=True) != home:
        raise RuntimeError('requires the disposable user’s real home')
    domain = f'gui/{os.getuid()}'
    subprocess.run(['/bin/launchctl', 'print', domain], check=True, stdout=subprocess.DEVNULL)
    label = 'situ.acceptance.' + uuid.uuid4().hex
    directory = home / 'Library/LaunchAgents'
    directory.mkdir(exist_ok=True)
    path = directory / (label + '.plist')
    if directory.resolve(strict=True) != directory or os.path.lexists(path):
        raise RuntimeError('refusing redirected or occupied fixture path')
    with tempfile.TemporaryDirectory() as temp:
        repo = Path(temp).resolve() / 'repo'
        app = repo / 'app'
        app.mkdir(parents=True)
        marker = app / 'anchor'
        marker.write_text('disposable data')
        argv = ['/usr/bin/true', str(marker)]
        (repo / 'situ.toml').write_text("repo_id='service-acceptance'\n[units]\napp='app'\n")
        manifest = app / 'unit.toml'
        header = "[unit]\nname='app'\n"
        manifest.write_text(header + "[[effects]]\nname='activate'\neffector='launchd'\non_remove='prune'\n[effects.params]\n" + f'name={json.dumps(label)}\npath={json.dumps(str(path))}\nprogram_arguments={json.dumps(argv)}\n')
        cli = [args.binary.resolve(strict=True), '--repo', repo, '--state-dir', Path(temp) / 'state', '--json']
        def apply(expected):
            r = subprocess.run(cli + ['apply'], capture_output=True, timeout=30)
            if r.returncode != expected:
                raise RuntimeError(r.stdout, r.stderr)
        target = domain + '/' + label
        def query():
            return subprocess.run(['/bin/launchctl', 'print', target], capture_output=True, timeout=10)
        if query().returncode == 0:
            raise RuntimeError('fixture service already exists')
        with path.open('xb') as f:
            plistlib.dump({'Label': label + '.wrong', 'ProgramArguments': argv}, f)
        try:
            apply(3)
            if query().returncode == 0:
                raise RuntimeError('wrong-label service was loaded')
            path.write_bytes(plistlib.dumps({'Label': label, 'ProgramArguments': argv}))
            apply(0)
            result = query()
            result.check_returncode()
            if os.fsencode(path) not in result.stdout:
                raise RuntimeError('loaded plist is not the fixture')
            manifest.write_text(header)
            path.write_bytes(plistlib.dumps({'Label': label + '.wrong', 'ProgramArguments': argv}))
            apply(3)
            if query().returncode != 0:
                raise RuntimeError('foreign-anchor service was removed')
            path.write_bytes(plistlib.dumps({'Label': label, 'ProgramArguments': argv}))
            apply(0)
            if query().returncode == 0:
                raise RuntimeError('owned service was not removed')
        finally:
            result = query()
            if result.returncode == 0 and os.fsencode(path) in result.stdout:
                subprocess.run(['/bin/launchctl', 'bootout', domain, path], check=True)
            path.unlink()


if __name__ == '__main__':
    main()
