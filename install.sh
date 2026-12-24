#!/bin/bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 PYTHONUTF8=1
version=v1.3.0
botunit=/etc/systemd/system/vpsguard-bot.service
botactive=0
base="https://raw.githubusercontent.com/stillpain/vps-guard/$version"
app=/opt/vpsguard
unit=/etc/systemd/system/vpsguard.service
cli=/usr/local/bin/vpsguard
etc=/etc/vpsguard
state=/var/lib/vpsguard
fail() { echo "VPS Guard: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail "请使用 sudo bash install.sh"
exec 9>/run/vpsguard-install.lock
flock -n 9 || fail "已有安装或卸载操作"
mode=${1:-}
case "$mode" in
  --uninstall)
    [[ -f $app/.owned ]] || fail "未检测到 VPS Guard 安装标志"
    if [[ -f $app/vpsguard-bot.service ]]; then
        systemctl disable --now vpsguard-bot.service
        rm -f -- "$botunit"
    fi
    systemctl disable --now vpsguard.service
    /usr/bin/python3 -Es "$app/vpsguard.py" remove-table
    rm -f -- "$cli" "$unit"
    rm -rf -- "$app" "$etc" "$state"
    systemctl daemon-reload
    echo "VPS Guard 已卸载"
    exit 0 ;;
  --local|"") ;;
  *) fail "用法：bash install.sh [--local | --uninstall]" ;;
esac
. /etc/os-release
[[ $ID == ubuntu && ($VERSION_ID == 22.04 || $VERSION_ID == 24.04) ]] || fail "仅支持 Ubuntu 22.04 / 24.04"
[[ -d /run/systemd/system ]] || fail "需要运行 systemd 的主机"
if [[ -e $botunit || -L $botunit ]]; then
    [[ -f $app/.owned && -f $app/vpsguard-bot.service && ! -L $botunit ]] || fail "主控服务名冲突"
    systemctl is-active --quiet vpsguard-bot.service && botactive=1
fi
for tool in python3 nft ip ss curl ssh ssh-keygen; do
    if ! command -v "$tool" >/dev/null; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 nftables iproute2 curl ca-certificates openssh-client
        break
    fi
done
existing=0
if [[ -f $app/.owned ]]; then
    existing=1
    [[ -f $etc/config.json && -f $unit && -f $cli ]] || fail "安装不完整，先检查配置及服务"
else
    for path in "$app" "$etc" "$state" "$unit" "$cli"; do
        [[ ! -e $path && ! -L $path ]] || fail "已有同名路径，拒绝覆盖 $path"
    done
fi
mkdir -p /opt /usr/local/bin
work=$(mktemp -d /opt/.vpsguard.XXXXXXXX)
stage=$work/new
mkdir -m 700 "$stage"
prepared=0
switching=0
active=0
enabled=0
cleanup() {
    local code=$?
    trap - EXIT
    set +e
    if ((code != 0)); then
        if ((switching)); then
            if ((botactive)); then systemctl stop vpsguard-bot; fi
            systemctl stop vpsguard.service
            if ((existing)); then
                if [[ -d $work/old ]]; then
                    if [[ -d $app ]]; then mv "$app" "$work/failed"; fi
                    mv "$work/old" "$app" || { echo "旧程序保留于 $work/old"; exit 1; }
                fi
                cp -p "$work/old-unit" "$unit"
                cp -p "$work/old-cli" "$cli"
                if [[ ! -f $app/vpsguard-bot.service ]]; then rm -f -- "$botunit"; else install -m644 "$app/vpsguard-bot.service" "$botunit"; fi
                systemctl daemon-reload
                if ((botactive)); then systemctl start vpsguard-bot; fi
                if (( !enabled )); then systemctl disable vpsguard.service; fi
                if ((active)); then systemctl reset-failed vpsguard.service; systemctl start vpsguard.service; fi
            else
                systemctl disable vpsguard.service
                if [[ -f $app/vpsguard.py ]]; then /usr/bin/python3 -Es "$app/vpsguard.py" remove-table; fi
                rm -f -- "$unit" "$cli" "$botunit"
                rm -rf -- "$app"
                systemctl daemon-reload
            fi
        fi
        if ((prepared && !existing)); then rm -rf -- "$etc" "$state"; fi
        echo "安装失败，请检查上述错误和 journalctl -u vpsguard" >&2
    fi
    rm -rf -- "$work"
    exit "$code"
}
trap cleanup EXIT
src=$(cd -- "$(dirname -- "$0")" && pwd)
echo "准备 VPS Guard $version"
for f in SHA256SUMS install.sh vpsguard.py guard.py firewall.py vpsguard.service bot.py fleet.py audit.py vpsguard-bot.service; do
    if [[ $mode == --local ]]; then
        cp -- "$src/$f" "$stage/$f"
    else
        curl --proto '=https' --retry 2 --connect-timeout 10 --max-time 45 -fsSL "$base/$f" -o "$stage/$f"
    fi
done
(
    cd "$stage"
    for f in install.sh vpsguard.py guard.py firewall.py vpsguard.service bot.py fleet.py audit.py vpsguard-bot.service; do
        hash=$(sha256sum "$f")
        grep -Fxq "$hash" SHA256SUMS || fail "$f SHA256 不匹配"
    done
    python3 -Es -m py_compile guard.py vpsguard.py firewall.py bot.py fleet.py audit.py
)
touch "$stage/.owned"
if unshare --net true 2>/dev/null; then
    unshare --net /usr/bin/python3 -Es "$stage/vpsguard.py" selftest
else
    echo "当前虚拟化环境无法创建隔离网络，将仅检查 nftables 规则语法。"
fi
if ((existing)); then
    systemctl is-active --quiet vpsguard.service && active=1
    systemctl is-enabled --quiet vpsguard.service && enabled=1
    cp -p "$unit" "$work/old-unit"
    cp -p "$cli" "$work/old-cli"
    echo "保留现有配置和本机统计"
else
    prepared=1
    install -dm700 "$etc" "$state"
    /usr/bin/python3 -Es "$stage/vpsguard.py" setup
fi
/usr/bin/python3 -Es "$stage/vpsguard.py" preflight
switching=1
if ((botactive)); then systemctl stop vpsguard-bot; fi
if ((existing)); then
    systemctl stop vpsguard.service
    mv "$app" "$work/old"
fi
mv "$stage" "$app"
install -m644 "$app/vpsguard.service" "$unit"
install -m644 "$app/vpsguard-bot.service" "$botunit"
printf '%s\n' '#!/bin/sh' 'export PATH=/usr/sbin:/usr/bin:/sbin:/bin PYTHONUTF8=1' \
    'exec /usr/bin/python3 -Es /opt/vpsguard/vpsguard.py "$@"' > "$work/cli"
install -m755 "$work/cli" "$cli"
systemctl daemon-reload
systemctl enable vpsguard.service
systemctl restart vpsguard.service
systemctl is-active --quiet vpsguard.service
if ((botactive)); then systemctl restart vpsguard-bot; fi
echo "安装完成。运行 sudo vpsguard 管理，sudo vpsguard disable 紧急解除全部封禁。"
