#!/bin/bash
# Run only on a disposable GitHub-hosted runner.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true ]]
iface=$(ip route show default | awk 'NR==1 {print $5}')
sudo nft add table inet vpsguard_canary
sudo bash dist/vps-guard-*.sh <<EOF
$iface
45443

test
n
EOF
sudo systemctl is-active vpsguard
sudo env GITHUB_ACTIONS=true bash tests/fleet.sh
sudo test "$(sudo stat -c %a /etc/vpsguard/config.json)" = 600
sudo vpsguard ban 192.0.2.123
sudo vpsguard ban 2001:db8::1
sudo systemctl restart vpsguard
sudo nft list set inet vpsguard ban4 | grep -F 192.0.2.123
sudo bash install.sh --local
sudo systemctl is-active vpsguard-bot
sudo nft list set inet vpsguard ban6 | grep -F 2001:db8::1
sudo vpsguard unban 2001:db8::1
sudo vpsguard disable
sudo vpsguard enable
sleep 12
sudo vpsguard top
sudo vpsguard traffic | grep -F MB
sudo vpsguard exempt udp 5050
sudo nft list set inet vpsguard skip_tcp | grep 45443
sudo systemctl is-active vpsguard
sudo vpsguard daily | grep -F GB
sudo bash install.sh --uninstall
sudo nft list table inet vpsguard_canary
sudo nft delete table inet vpsguard_canary
if sudo nft list table inet vpsguard; then exit 1; fi
sudo test ! -e /etc/vpsguard
