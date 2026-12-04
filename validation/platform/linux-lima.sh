#!/bin/bash
# Run on Apple Silicon. Argument: unused path for the Linux release artifact.
# Optional SITU_UBUNTU_IMAGE: local copy of the pinned ARM64 cloud image below.
set -euo pipefail
out=${1:?usage: bash linux-lima.sh OUTPUT}
[[ ! -e $out ]] || { echo 'output exists' >&2; exit 1; }
root=$(cd "$(dirname "$0")/../.." && pwd)
d=$(mktemp -d /tmp/situ-lima.XXXXXX)
mkdir "$d/home"
ctl() { env -i HOME="$d/home" USER="$(id -un)" LIMA_HOME="$d/lima" PATH="$(dirname "$(command -v limactl)"):/usr/bin:/bin:/usr/sbin:/sbin" limactl "$@"; }
cleanup() {
  if [[ -d $d/lima/guest ]]; then
    ctl delete --force guest || { echo "cleanup failed; private LIMA_HOME=$d/lima" >&2; return 1; }
  fi
  rm -rf "$d"
}
trap cleanup EXIT
image=${SITU_UBUNTU_IMAGE:-https://cloud-images.ubuntu.com/releases/resolute/release-20260927/ubuntu-26.04-server-cloudimg-arm64.img}
python3 - "$image" > "$d/guest.yaml" <<'PY'
import json, sys
print(json.dumps(dict(images=[dict(location=sys.argv[1], arch='aarch64', digest='sha256:63a93bd5a8d76e33b15ceb5daa3657bd79be804748051ab178e643b0f5da22e7')], vmType='vz', cpus=4, memory='4GiB', disk='12GiB', plain=True, mounts=[], ssh=dict(loadDotSSHPubKeys=False, forwardAgent=False), propagateProxyEnv=False)))
PY
ctl start --tty=false --timeout=5m "$d/guest.yaml"
# Plain mode provides SSH but no Lima guest agent. Use only the generated
# guest identity/config; never forward an agent or inherit a login ssh config.
guest() {
  local cmd
  printf -v cmd '%q ' "$@"
  env -u SSH_AUTH_SOCK /usr/bin/ssh -T -o ForwardAgent=no -o IdentityAgent=none -F "$d/lima/guest/ssh.config" lima-guest "cd /tmp && $cmd"
}
# Read to EOF before accepting the snapshot; procfs files can report size zero.
guest python3 - /proc/self/mountinfo <<'PY'
from pathlib import Path
import re
import sys

root_seen = False
for line in Path(sys.argv[1]).read_bytes().splitlines():
    fields, sep, tail = line.partition(b' - ')
    mount = fields.split()
    if (not sep or len(mount) < 6 or len(tail.split()) != 3
            or not all(n.isdigit() for n in mount[:2])
            or not re.fullmatch(rb'[0-9]+:[0-9]+', mount[2])
            or not all(p.startswith(b'/') for p in mount[3:5])):
        sys.exit('malformed mountinfo record')
    if tail.split()[0] in (b'9p', b'virtiofs'):
        sys.exit('unexpected shared mount')
    root_seen |= mount[4] == b'/'
if not root_seen:
    sys.exit('mountinfo has no root mount')
PY
guest bash -ec 'test -z "${SSH_AUTH_SOCK:-}"; sudo apt-get update; sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends curl ca-certificates build-essential pkg-config libssl-dev zlib1g-dev python3 dconf-cli dconf-service dbus-daemon python3-gi; sudo touch /run/situ-acceptance-vm; mkdir -m 700 /tmp/situ-src /tmp/situ-profile'
# Stream only build inputs to the local VM. No .git, target, dotfiles or host home.
(cd "$root" && { printf '%s\0' Cargo.toml Cargo.lock rust-toolchain.toml Makefile README.md LICENSE-MIT LICENSE-APACHE validation/platform/accept.py validation/platform/linux-service.py validation/platform/linux-elevation.py; find crates -type f \( -name '*.rs' -o -name '*.toml' -o -name '*.lua' -o -name '*.hex' \) -print0; } | COPYFILE_DISABLE=1 tar --no-xattrs --null -T - -cf -) | guest tar xf - -C /tmp/situ-src
# The image's distro rustc may be older than the workspace rust-version.
# Install as the guest user, then pass real binaries to the isolated fixture.
guest bash -ec 'cd /tmp/situ-src; curl --proto "=https" -fsSLo /tmp/rustup-init https://static.rust-lang.org/rustup/dist/aarch64-unknown-linux-gnu/rustup-init; chmod 700 /tmp/rustup-init; /tmp/rustup-init -y --no-modify-path --default-toolchain none; "$HOME/.cargo/bin/rustup" show active-toolchain'
result=0
guest bash -ec 'cd /tmp/situ-src; export PATH="$(dirname "$("$HOME/.cargo/bin/rustup" which rustc)"):$PATH"; export XDG_CONFIG_HOME=/tmp/situ-profile; dbus-run-session -- python3 validation/platform/accept.py /tmp/release --disposable-native' || result=$?
if guest test -x /tmp/release/situ; then
  mkdir -m 700 "$out"
  guest tar cf - -C /tmp/release . | tar xf - -C "$out"
  file "$out/situ"
  guest python3 /tmp/situ-src/validation/platform/linux-service.py /tmp/release/situ || result=$?
  guest python3 /tmp/situ-src/validation/platform/linux-elevation.py /tmp/release || result=$?
fi
exit "$result"
