#!/bin/bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]]
tmp=$(mktemp -d /root/vpsguard-ci.XXXXXX)
trap 'if [[ -f "$tmp/pid" ]]; then kill "$(cat "$tmp/pid")"; fi; rm -rf -- "$tmp"' EXIT
ssh-keygen -q -N '' -t ed25519 -f "$tmp/host"
ssh-keygen -q -N '' -t ed25519 -f /etc/vpsguard/fleet_ed25519
printf 'restrict,command="/usr/local/bin/vpsguard rpc" %s\n' "$(cat /etc/vpsguard/fleet_ed25519.pub)" > "$tmp/authorized"
mkdir -p /run/sshd
/usr/sbin/sshd -f /dev/null -h "$tmp/host" -p 41277 -o ListenAddress=127.0.0.1 \
    -o PidFile="$tmp/pid" -o AuthorizedKeysFile="$tmp/authorized" \
    -o PasswordAuthentication=no -o PermitRootLogin=forced-commands-only
vpsguard add ci 127.0.0.1 41277 < "$tmp/host.pub"
python3 - <<'PY'
import fleet as f
nodes=f.nodes()
assert "ci" in nodes
assert all(f.batch(nodes,"status").values())
assert f.remote("ci",nodes["ci"],"limits","2 10 60")
assert f.remote("ci",nodes["ci"],"ban","192.0.2.201")
assert "192.0.2.201" in f.remote("ci",nodes["ci"],"bans","")
assert f.remote("ci",nodes["ci"],"unban","192.0.2.201")
assert f.batch({"ci":nodes["ci"]},"restart","sshd")=={"ci":None}
PY
vpsguard remove ci
systemctl enable --now vpsguard-bot
systemctl is-active vpsguard-bot
