"""Small fixed set of operations shared by local and SSH-managed nodes."""
import concurrent.futures
import contextlib
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import firewall as fw
import guard as g
import audit

ETC = g.CONFIG.parent
NODES = ETC / "nodes.json"
KEY = ETC / "fleet_ed25519"
READ = {"status", "top", "daily", "logs", "bans", "list", "alerts", "services", "report","heavy","history"}
READ |= audit.COMMANDS
WRITE = {"enable", "disable", "ban", "dayban", "unban", "allow", "unallow", "limits", "restart"}
UNITS = ("vpsguard", "xray", "sing-box", "x-ui")


def validate(op, arg):
    if op not in READ | WRITE or not isinstance(arg, str) or len(arg) > 100:
        raise ValueError("不支持的操作")
    if op in audit.COMMANDS:
        audit.period(op,arg)
        return arg
    if op in {"ban", "dayban", "unban"}:
        return str(fw.addr(arg))
    if op in {"allow", "unallow"}:
        return str(ipaddress.ip_network(arg))
    if op == "limits":
        b, minutes = arg.split()
        if not (0 < float(b) <= 1e6 and 1 <= int(minutes) <= 10080):
            raise ValueError("阈值或时长无效")
        return f"{float(b)} {int(minutes)}"
    if op == "restart" and arg in UNITS:
        return arg
    if op == "alerts":
        return str(int(arg))
    if arg or op == "restart":
        raise ValueError("参数无效")
    return ""


def cpu():
    fields = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(fields), fields[3] + fields[4]


def system():
    a, i = cpu()
    time.sleep(0.2)
    b, j = cpu()
    mem = dict(re.findall(r"^(MemTotal|MemAvailable):\s+(\d+)", Path("/proc/meminfo").read_text(), re.M))
    used = int(mem["MemTotal"])-int(mem["MemAvailable"])
    disk = shutil.disk_usage("/")
    uptime = int(float(Path("/proc/uptime").read_text().split()[0]))
    return (f"运行 {uptime//86400}天 {uptime//3600%24}小时 · 负载 {os.getloadavg()[0]:.2f}\n"
            f"CPU {100*(1-(j-i)/max(1,b-a)):.1f}% · 内存 {used//1024}/{int(mem['MemTotal'])//1024} MiB\n"
            f"根分区 {disk.used/1e9:.1f}/{disk.total/1e9:.1f} GB")


def stats(db, today):
    rows = dict((day,(rx,tx)) for day,rx,tx in db.execute("SELECT * FROM daily"))
    days = [rows.get((today-dt.timedelta(days=i)).isoformat()) for i in range(30)]
    def line(name, items):
        valid = [r for r in items if r is not None]
        if not valid:
            return name+" 暂无数据"
        rx, tx = map(sum, zip(*valid))
        return f"{name} ↓{rx/1e9:.3f} ↑{tx/1e9:.3f} GB"
    return "\n".join([line("今日",days[:1]),line("昨日",days[1:2]),
                      line("近7天",days[:7]),line("近30天",days)])


def read(db, op, arg):
    if op in audit.COMMANDS:
        return audit.report(db,op,arg)
    if op in ("heavy","history"):
        return g.history(db,"list" if op=="history" else "",short=True)
    c = g.config()
    if op == "alerts":
        last = db.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
        after = int(arg)
        data = [] if after < 0 else db.execute(
            "SELECT id,ts,msg FROM events WHERE id>? ORDER BY id LIMIT 10",(after,)).fetchall()
        return [data[-1][0] if data else last, data]
    if op == "logs":
        return "\n".join(g.stamp(t)+" "+msg for t,msg in db.execute(
            "SELECT ts,msg FROM events ORDER BY id DESC LIMIT 8")) or "暂无事件"
    if op == "services":
        return "\n".join(unit+" "+subprocess.run(
            ["systemctl","is-active",unit],capture_output=True,text=True).stdout.strip() for unit in UNITS)
    if op == "list":
        return "白名单\n"+("\n".join(c["allow"]) or "空")
    bans = db.execute("SELECT ip,until FROM bans WHERE until>? ORDER BY until",(time.time(),)).fetchall()
    if op == "bans":
        return f"封禁 {len(bans)} 个\n"+"\n".join(
            f"{ip} 剩余 {max(1,int((t-time.time())/60))} 分钟" for ip,t in bans[:30])
    summary = stats(db, dt.date.today())
    if op == "daily":
        return summary
    row = db.execute("SELECT value FROM live WHERE id=1").fetchone()
    live = json.loads(row[0]) if row else {}
    fresh = time.time()-live.get("ts",0) < 30
    if op == "top":
        return (g.display(live["top"][:10]) or "暂无来源") if fresh else "采样已过期"
    rates = f"↓{live['rx']:.2f} ↑{live['tx']:.2f} Mbps" if fresh else "⚠️ 采样已过期"
    since = time.time()-86400
    count, blocked = db.execute("SELECT count(*),sum(msg LIKE '⛔%') FROM events WHERE ts>?",(since,)).fetchone()
    if op == "status":
        summary = summary.splitlines()[0]
    return (f"{c['name']} · {rates}\n{system()}\n{summary}\n"
            f"自动防护{'开' if c['enabled'] else '关'} · 封禁 {len(bans)} 个\n"
            f"自动 >100 MB/5分钟 封24h / 整机 {c['host_threshold']} Mbps · 手动 {c['duration']} 分钟\n"
            f"24h 事件 {count} · 新封禁 {blocked or 0}")


def execute(op, arg=""):
    import vpsguard
    arg = validate(op,arg)
    with contextlib.closing(g.database()) as db:
        if op in READ:
            return read(db,op,arg)
        with db:
            g.event(db,dict(g.config(),token=""),f"管理请求 {op} {arg}")
        if op == "restart":
            subprocess.run(["systemctl","restart",arg+".service"],check=True,timeout=50)
        elif op in {"limits","dayban"}:
            with g.locked(db) as c:
                if op == "dayban":
                    g.ban(db, dict(c,duration=1440),arg,"手动封禁")
                else:
                    b,m = arg.split()
                    c.update(host_threshold=float(b),duration=int(m))
                    g.save(c)
        else:
            vpsguard.changes(db,op,[arg])
        return "✅ 已完成 "+op+" "+arg


def rpc():
    # The original SSH command is intentionally ignored.
    try:
        op,arg = json.loads(sys.stdin.buffer.readline(2048))
        with contextlib.redirect_stdout(sys.stderr):
            result = execute(op,arg)
        print(json.dumps(result))
    except Exception:
        sys.exit("操作被拒绝或执行失败")


def nodes():
    return {"local":None, **(json.loads(NODES.read_text()) if NODES.exists() else {})}


def remote(name, node, op, arg):
    if node is None:
        return execute(op,arg)
    args = ["ssh","-F","/dev/null","-T","-o","BatchMode=yes","-o","IdentitiesOnly=yes",
            "-o","StrictHostKeyChecking=yes","-o","ConnectTimeout=5","-o","GlobalKnownHostsFile=/dev/null",
            "-o",f"UserKnownHostsFile={ETC/name}.host","-o",f"HostKeyAlias={name}",
            "-i",str(KEY),"-p",str(node["port"]),"root@"+node["host"],"vpsguard rpc"]
    p = subprocess.run(args,input=json.dumps([op,arg])+"\n",capture_output=True,text=True,
                       check=True,timeout=60 if op=="restart" else 12)
    return json.loads(p.stdout)


def batch(targets, op, arg=""):
    def run(item):
        name,node = item
        try:
            value = remote(name,node,op,arg)
            if op != "alerts" and not isinstance(value,str):
                raise ValueError()
            return name,value
        except Exception:
            return name,None
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        return dict(pool.map(run,targets.items()))


def manage(cmd, args):
    if cmd == "hub":
        c = g.config()
        if not c["chat"].isdigit() or int(c["chat"])<=0 or not c["token"]:
            sys.exit("先用 sudo vpsguard telegram 配置本人的正数私聊 ID 和机器人")
        if not KEY.exists():
            fw.call("ssh-keygen","-q","-t","ed25519","-N","","-f",str(KEY))
        subprocess.run(["systemctl","enable","--now","vpsguard-bot.service"],check=True)
        print("已开启主控，请私聊机器人 /start。加入其他 VPS 时将下面整行单独追加到节点 /root/.ssh/authorized_keys")
        print('restrict,command="/usr/local/bin/vpsguard rpc" '+Path(str(KEY)+".pub").read_text().strip())
        return
    if cmd == "bot":
        import bot
        bot.run()
        return
    if cmd == "rpc":
        rpc()
        return
    data = nodes()
    del data["local"]
    if not args or cmd == "nodes":
        print("节点", ["local",*data])
        return
    name = args[0]
    if not re.fullmatch("[a-z][a-z0-9_-]{0,23}",name) or name in {"local","all"}:
        sys.exit("节点名用小写字母开头，限 24 字符，不能为 local 或 all")
    if cmd=="add":
        if name in data or len(args)!=3:
            sys.exit("请用新名字，格式 add 名称 主机 SSH端口")
        host,port = args[1:]
        if not re.fullmatch(r"[a-zA-Z0-9:.-]+",host) or not 1<=int(port)<=65535:
            sys.exit("主机或端口无效")
        pub = input("请从节点控制台复制 /etc/ssh/ssh_host_ed25519_key.pub 内容：").split()
        if len(pub)<2 or pub[0]!="ssh-ed25519" or not re.fullmatch(r"[A-Za-z0-9+/=]+",pub[1]):
            sys.exit("公钥无效")
        (ETC/(name+".host")).write_text(f"{name} ssh-ed25519 {pub[1]}\n")
        data[name]=dict(host=host,port=int(port))
        if batch({name:data[name]},"status")[name] is None:
            sys.exit("节点验证失败，请检查密钥、SSH 和节点版本")
    elif cmd=="remove":
        data.pop(name,None)
        print("请同时在节点 authorized_keys 中移除对应的主控公钥")
    tmp=NODES.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(NODES)
    subprocess.run(["systemctl","try-restart","vpsguard-bot.service"],check=True)
    print("节点", ["local",*data])
