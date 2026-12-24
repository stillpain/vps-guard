#!/usr/bin/python3
"""Local, root-only VPS Guard control utility."""
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import firewall as fw
import guard as g

BASE = Path(__file__).resolve().parent
URL = "https://github.com/stillpain/vps-guard/releases/latest/download"


def ask(label, default=""):
    s = input(f"{label} [{default}] " if default != "" else label + " ").strip()
    return s or str(default)


def notify_setup(c):
    if ask("配置 Telegram？输入 y 进行测试，n 仅在本机记录", "y").lower() == "n":
        c.update(token="", chat="")
        return
    while True:
        token = getpass.getpass("Bot Token（不回显）: ").strip()
        chat = ask("Chat ID")
        if re.fullmatch(r"\d+:[A-Za-z0-9_-]+", token) and re.fullmatch(r"-?\d+", chat):
            trial = dict(c, token=token, chat=chat)
            if g.send(trial, f"✅ VPS Guard | {c['name']} 测试通知"):
                print("测试通知已送达")
                c.update(token=token, chat=chat)
                return
        print("测试失败，请确认机器人已收到 /start、凭据正确且服务器可访问 Telegram。")
        if ask("重试？n 保留原有设置", "y").lower() == "n":
            return


def ssh_info():
    ports = {22}
    sources = set()
    env = os.environ.get("SSH_CONNECTION", "").split()
    if len(env) == 4:
        sources.add(str(fw.addr(env[0])))
        ports.add(int(env[3]))
    try:
        for line in fw.call("sshd", "-T").splitlines():
            if line.startswith("port "):
                ports.add(int(line.split()[1]))
    except (OSError, RuntimeError):
        pass
    for line in fw.call("ss", "-Hlnpt").splitlines():
        if '"sshd' in line:
            ports.add(int(line.split()[3].rsplit(":", 1)[1]))
    # sudo often clears SSH_CONNECTION. Only trust this terminal's ancestors.
    pid = os.getppid()
    parents = set()
    while pid > 1 and pid not in parents:
        parents.add(pid)
        data = Path(f"/proc/{pid}/status").read_text()
        pid = int(re.search(r"PPid:\s+(\d+)", data)[1])
    for line in fw.call("ss", "-Hntp", "state", "established").splitlines():
        if '"sshd' in line and any(int(k) in parents for k in re.findall(r"pid=(\d+)", line)):
            local, remote = line.split("users:", 1)[0].split()[-2:]
            ports.add(int(local.rsplit(":", 1)[1]))
            remote = remote.rsplit(":", 1)[0].strip("[]").split("%")[0]
            a = fw.addr(remote)
            sources.add(str(getattr(a, "ipv4_mapped", None) or a))
    return ports, sorted(sources)


def choose_ports(text, ssh):
    ports = sorted(set(int(x) for x in text.replace("，", ",").split(",")))
    if ssh.intersection(ports):
        raise ValueError("保护端口与 SSH 冲突，拒绝启用")
    if any(not 1 <= p <= 65535 for p in ports):
        raise ValueError("TCP 端口必须在 1 到 65535 之间")
    return ports


def wizard():
    c = dict(g.DEFAULT)
    interfaces = [p.name for p in Path("/sys/class/net").iterdir() if p.name != "lo"]
    route = fw.call("ip", "route", "show", "default") or fw.call("ip", "-6", "route", "show", "default")
    m = re.search(r"\bdev (\S+)", route)
    print("可选网卡", ", ".join(interfaces))
    name = ask("请选择公网网卡", m[1] if m else "")
    if name not in interfaces:
        raise ValueError("网卡不存在")
    c["interface"] = name
    print("TCP 监听列表（容器映射请填外部端口）")
    print(fw.call("ss", "-Hlnpt"))
    ssh, sources = ssh_info()
    print("排除 SSH 端口", sorted(ssh))
    c["ports"] = choose_ports(ask("输入 V2bX 常驻豁免 TCP 端口，多个用逗号分隔"), ssh)
    c["ssh_ports"]=sorted(ssh)
    print("自动识别的 SSH 白名单", sources or "无，请补填当前管理 IP")
    extra = ask("补充白名单 IP 或 CIDR，逗号分隔，回车跳过")
    c["allow"] = sorted({str(ipaddress.ip_network(n.strip())) for n in sources+extra.split(",") if n.strip()})
    print("严格模式会封禁共享同一出口的所有客户端。请核对以上端口与网卡。")
    c["name"] = ask("服务器名称", c["name"])
    notify_setup(c)
    g.save(c)


def status(db, top=False):
    c = g.config()
    data = db.execute("SELECT value FROM live WHERE id=1").fetchone()
    live = json.loads(data[0]) if data else {}
    daily = db.execute("SELECT rx,tx FROM daily WHERE day=?", (time.strftime("%F"),)).fetchone() or (0,0)
    banned = db.execute("SELECT count(*) FROM bans WHERE until>?", (time.time(),)).fetchone()[0]
    service = subprocess.run(["systemctl","is-active","--quiet","vpsguard"]).returncode == 0
    fresh = time.time() - live.get("ts", 0) < 25
    print("\n━━ VPS Guard 流量防护中心 ━━")
    print("服务", "运行中" if service else "未运行", "| 自动防护设置", "开" if c["enabled"] else "关",
          "| Telegram", "开" if c["token"] else "未配置")
    print("网卡", c["interface"], "| 生效豁免", live.get("bypass","等待采样"), "| 封禁", banned)
    print(f"今日入站 {daily[0]/1e9:.3f} GB | 出站 {daily[1]/1e9:.3f} GB")
    if not fresh:
        print("等待新样本，若长时间无数据请检查 journalctl -u vpsguard")
        return
    print(f"实时入站 {live['rx']:.3f} Mbps | 出站 {live['tx']:.3f} Mbps")
    if top:
        print("最近一次采样排行（连入显示目标端口，回包显示远端端口）")
        print(g.display(live["top"]) or "暂无 TCP/UDP 数据")


def changes(db, cmd, args):
    with g.locked(db) as c:
        if cmd == "disable":
            c["enabled"] = False
            g.save(c)
            if fw.exists():
                fw.clear()
            db.execute("DELETE FROM bans")
            g.event(db, c, "自动防护已关闭，全部封禁已清除")
        elif cmd == "enable":
            c["enabled"] = True
            g.save(c)
            g.event(db, c, "自动防护已开启")
        elif cmd in ("ban", "unban"):
            ip = str(fw.addr(args[0] if args else ask("IP")))
            if cmd == "ban":
                g.ban(db, c, ip, "手动封禁")
            else:
                g.release(db, c, ip, "手动解封")
        elif cmd in ("allow", "unallow"):
            net = ipaddress.ip_network(args[0])
            networks = set(c["allow"])
            if cmd == "allow":
                networks.add(str(net))
                for ip, in db.execute("SELECT ip FROM bans").fetchall():
                    if fw.addr(ip) in net:
                        g.release(db, c, ip, "白名单解封")
            else:
                networks.discard(str(net))
            c["allow"] = sorted(networks)
            g.save(c)
            print("白名单", c["allow"])


def settings(db, telegram):
    c = g.config()
    if telegram:
        notify_setup(c)
        keys = ["chat", "token"]
    else:
        print("自动策略固定：5 分钟 >100 MB 封 24 小时")
        c["host_threshold"] = float(ask("整机阈值 Mbps", c["host_threshold"]))
        c["duration"] = int(ask("手动封禁分钟数", c["duration"]))
        if not (0 < c["threshold"] <= 1e6 and 0 < c["host_threshold"] <= 1e6
                and 1 <= c["duration"] <= 10080):
            raise ValueError("阈值必须为正数，封禁时间应为 1 至 10080 分钟")
        keys = ["threshold","host_threshold","duration"]
    with g.locked(db) as current:
        if telegram and (current["chat"], current["token"]) != (c["chat"], c["token"]):
            db.execute("DELETE FROM pending")
        current.update({key: c[key] for key in keys})
        g.save(current)


def lifecycle(cmd):
    if cmd == "uninstall":
        if ask("卸载并删除本地配置、凭据及统计？输入 DELETE 确认") == "DELETE":
            os.execl("/bin/bash", "bash", str(BASE/"install.sh"), "--uninstall")
        return
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("install.sh", "SHA256SUMS"):
            fw.call("curl", "-fsSL", "--proto", "=https", "--max-time", "10",
                    f"{URL}/{name}", "-o", f"{tmp}/{name}")
        import hashlib
        digest = hashlib.sha256(Path(tmp, "install.sh").read_bytes()).hexdigest()
        if f"{digest}  install.sh" not in Path(tmp, "SHA256SUMS").read_text().splitlines():
            raise ValueError("安装程序校验失败")
        subprocess.run(["bash", f"{tmp}/install.sh"], check=True)


def cli(db, cmd, args):
    if cmd=="exempt":
        with g.locked(db) as c:
            if args:
                if len(args)!=2 or args[0] not in ("tcp","udp"):
                    raise ValueError("用法 exempt tcp 8443,443 或 exempt udp 443")
                ports=choose_ports(args[1],set())
                key="ports" if args[0]=="tcp" else "udp_ports"
                c[key]=sorted(set(c.get(key,[]))|set(ports))
                g.save(c)
            print("配置豁免（约 10 秒更新，实际以 status 为准）",g.audit.exemptions(c,g.audit.sockets()))
        return
    if cmd in g.audit.COMMANDS:
        print(g.audit.report(db,cmd," ".join(args)))
        return
    if cmd == "heavy":
        print(g.history(db,args[0] if args else ""))
        return
    if cmd in ("status", "top"):
        status(db, cmd == "top")
    elif cmd == "watch":
        try:
            while True:
                print("\033[H\033[2J", end="")
                status(db, True)
                print("Ctrl+C 返回")
                time.sleep(10)
        except KeyboardInterrupt:
            return
    elif cmd == "daily":
        for day, rx, tx in db.execute("SELECT * FROM daily ORDER BY day DESC"):
            print(f"{day}  入站 {rx/1e9:.4f} GB  出站 {tx/1e9:.4f} GB")
    elif cmd == "bans":
        for ip, until in db.execute("SELECT * FROM bans ORDER BY until DESC"):
            print(ip, "解封时间", g.stamp(until))
        print("近期事件")
        for ts, msg in db.execute("SELECT ts,msg FROM events ORDER BY id DESC LIMIT 30"):
            print(g.stamp(ts), msg)
    elif cmd in ("update", "uninstall"):
        lifecycle(cmd)
    elif cmd in ("thresholds", "telegram"):
        settings(db, cmd == "telegram")
    elif cmd in ("allow", "unallow") and not args:
        print(g.config()["allow"])
    elif cmd in ("enable","disable","ban","unban","allow","unallow"):
        changes(db, cmd, args)
    else:
        raise ValueError("未知命令，运行 sudo vpsguard 查看菜单")


def menu(db):
    while True:
        status(db)
        print(""" 1. 实时监控       2. 来源 IP 排行
 3. 每日统计       4. 封禁与事件
 5. 手动封禁/解封  6. 管理白名单
 7. 修改阈值       8. Telegram 设置
 9. 开启/暂停防护  10. 更新程序
 11. 卸载          12. 今日流量账单\n 13. 应用排行      14. IP 排行\n 15. 端口排行      0. 退出""")
        k = ask("请选择")
        if k == "0":
            return
        cmd = {"12":"traffic","13":"process","14":"iptop","15":"porttop","1":"watch","2":"top","3":"daily","4":"bans","7":"thresholds",
               "8":"telegram","10":"update","11":"uninstall"}.get(k)
        args = []
        if k in ("5","6","9"):
            if k == "6":
                print("当前白名单", g.config()["allow"])
            pair = {"5": ("ban","unban"), "6": ("allow","unallow"), "9": ("enable","disable")}[k]
            choice = ask(f"1 {pair[0]} / 2 {pair[1]}（关闭会解除全部封禁），回车返回")
            if choice in ("1","2"):
                cmd = pair[int(choice)-1]
                if k == "6":
                    args = [ask("IP 或 CIDR")]
        if cmd:
            try:
                cli(db, cmd, args)
            except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
                print("操作失败", exc)
            if cmd == "update":
                return
            input("回车返回")


def main():
    if os.geteuid():
        sys.exit("请使用 sudo vpsguard")
    os.umask(0o077)
    os.environ["LC_ALL"] = "C.UTF-8"
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd in ("hub","bot","rpc","add","remove","nodes"):
        import fleet
        fleet.manage(cmd,sys.argv[2:])
    elif cmd == "setup":
        wizard()
    elif cmd == "selftest":
        fw.selftest()
    elif cmd == "daemon":
        g.daemon()
    elif cmd == "remove-table":
        fw.remove()
    elif cmd == "preflight":
        c = g.config()
        ports, _ = ssh_info()
        choose_ports(",".join(map(str,c["ports"])), set())
        g.total(c["interface"])
        fw.call("nft","-c","-f","-",data=fw.rules(c["interface"],c["ports"],g.audit.exemptions(c,g.audit.sockets())).replace(
            "inet vpsguard", "inet vpsguard_check"))
    else:
        db = g.database()
        try:
            if cmd:
                cli(db, cmd, sys.argv[2:])
            else:
                menu(db)
        finally:
            db.close()


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit(1)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as e:
        sys.exit(f"VPS Guard 操作失败：{e}")
