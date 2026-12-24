"""Bounded hourly metadata accounting. Socket attribution is best effort."""
import collections
import datetime as dt
import ipaddress
import re
import subprocess
import time

import firewall as fw

COMMANDS = {"traffic","yesterday","iptop","porttop","process","unknown","blocked"}


def schema(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS usage_hour (
        hour TEXT PRIMARY KEY, rx INTEGER, tx INTEGER, dropped INTEGER, observed INTEGER);
    CREATE TABLE IF NOT EXISTS usage_peer (
        hour TEXT, category TEXT, ip TEXT, port TEXT, app TEXT, pid TEXT, volume INTEGER,
        PRIMARY KEY(hour,category,ip,port,app,pid)) WITHOUT ROWID;
    """)


def endpoint(text):
    host, port = text.rsplit(":",1)
    host = host.strip("[]").split("%")[0]
    if host != "*":
        addr = ipaddress.ip_address(host)
        host = str(getattr(addr,"ipv4_mapped",None) or addr)
    return host,int(port) if port.isdigit() else 0


def sockets():
    mapping = collections.defaultdict(set)
    try:
        output = fw.call("ss","-Hantup")
    except (RuntimeError,OSError,subprocess.TimeoutExpired):
        raise RuntimeError("读取监听端口失败，保留现有防火墙规则")
    for line in output.splitlines():
        fields = line.split(None,6)
        if len(fields)<7:
            continue
        proto,state,_,_,local,peer,users = fields
        try:
            _,port = endpoint(local)
            remote,rport = endpoint(peer)
        except ValueError:
            continue
        owners = re.findall(r'"([^"]+)",pid=(\d+)',users)
        if state in {"LISTEN","UNCONN"}:
            mapping[proto,port].update(owners)
        elif rport:
            mapping[proto,port,remote].update(owners)
            mapping[proto,remote,rport].update(owners)
    return mapping


def owner(mapping, direction, proto, ip, port):
    key = (proto,port,ip) if direction=="original" else (proto,ip,port)
    matches = mapping.get(key)
    if not matches and direction=="original":
        matches = mapping.get((proto,port))
    if not matches or len(matches)>1:
        return "未归属","-"
    return next(iter(matches))


def record(db, rx, tx, dropped, rows):
    hour = time.strftime("%Y-%m-%d %H")
    db.execute("""INSERT INTO usage_hour VALUES(?,?,?,?,?)
        ON CONFLICT(hour) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx,
        dropped=dropped+excluded.dropped,observed=observed+excluded.observed""",
        (hour,rx,tx,dropped,sum(row[-1] for row in rows)))
    db.executemany("""INSERT INTO usage_peer VALUES(?,?,?,?,?,?,?)
        ON CONFLICT DO UPDATE SET volume=volume+excluded.volume""",
        ((hour,*row) for row in rows))
    cutoff = (dt.date.today()-dt.timedelta(days=29)).isoformat()
    db.execute("DELETE FROM usage_hour WHERE hour<?",(cutoff,))
    db.execute("DELETE FROM usage_peer WHERE hour<?",(cutoff,))
    if db.execute("SELECT count(*) FROM usage_peer").fetchone()[0]>150000:
        # Evict oldest, then smallest. Retain totals to expose missing details.
        db.execute("""DELETE FROM usage_peer WHERE (hour,category,ip,port,app,pid) IN
            (SELECT hour,category,ip,port,app,pid FROM usage_peer
             ORDER BY hour,volume LIMIT 35000)""")


def period(cmd,arg):
    if arg:
        fmt = "%Y-%m-%d %H" if " " in arg else "%Y-%m-%d"
        return dt.datetime.strptime(arg,fmt).strftime(fmt)
    return (dt.date.today()-dt.timedelta(days=int(cmd=="yesterday"))).isoformat()


def report(db, cmd, arg=""):
    when = period(cmd,arg)
    key = (when,when+"~")
    rx,tx,drop,seen = db.execute("""SELECT sum(rx),sum(tx),sum(dropped),sum(observed)
        FROM usage_hour WHERE hour BETWEEN ? AND ?""",key).fetchone()
    if rx is None:
        return when+" 暂无 v1.3 数据（节点本地时间）"
    lines = [when+f" ↓{rx/1e6:.2f} ↑{tx/1e6:.2f} MB",
             f"已丢弃 {drop/1e6:.2f} MB · 网卡差额 {(rx-drop-seen)/1e6:.2f} MB"]
    if cmd=="blocked":
        return "\n".join(lines)
    if cmd in {"traffic","yesterday"}:
        for category,amount in db.execute("""SELECT category,sum(volume) FROM usage_peer
                WHERE hour BETWEEN ? AND ? GROUP BY category ORDER BY 2 DESC""",key):
            lines.append(f"{category} {amount/1e6:.2f} MB")
    select = {"iptop":"category,ip","porttop":"category,port",
              "process":"app","unknown":"category,ip,port"}.get(cmd,"category,ip,port,app,pid")
    extra = " AND app='未归属'" if cmd=="unknown" else ""
    order = "CASE WHEN category='业务' THEN 0 ELSE 1 END," if "category" in select else ""
    rows = db.execute(f"""SELECT {select},sum(volume) FROM usage_peer
        WHERE hour BETWEEN ? AND ? {extra} GROUP BY {select}
        ORDER BY {order}sum(volume) DESC LIMIT 20""",key)
    lines.append("入站明细 MB（回包列远端口，应用/PID 为采样推断）")
    for *labels,n in rows:
        lines.append(" ".join(labels)+f" {n/1e6:.3f}")
    return "\n".join(lines)


def exemptions(c, mapping):
    tcp = {22, *c["ports"], *c.get("ssh_ports",[])}
    udp = set(c.get("udp_ports",[]))
    for key,owners in mapping.items():
        if len(key)!=2:
            continue
        proto, port = key
        for name,_ in owners:
            if name.lower()=="v2bx" or (proto=="tcp" and name.lower().startswith("sshd")):
                (tcp if proto=="tcp" else udp).add(port)
    return {"tcp":sorted(tcp),"udp":sorted(udp)}


def category(c,direction,proto,ip,port):
    if fw.protected(ip,c["allow"]):
        return "白名单"+("回包" if direction=="reply" else "连入")
    if direction=="reply":
        return "回包"
    if fw.exempt(c,proto,port):
        return "豁免端口"
    return "业务"


class Window:
    """At most 30 ten-second deltas. One shared total per source."""
    def __init__(self):
        self.samples=collections.deque()
        self.total=collections.Counter()

    def feed(self, now, amounts):
        while self.samples and (now-self.samples[0][0]>=300 or len(self.samples)>=30):
            _,old=self.samples.popleft()
            self.total.subtract(old)
            for ip in old:
                if self.total[ip]<=0:
                    del self.total[ip]
        self.samples.append((now,amounts))
        self.total.update(amounts)
        return {ip:self.total[ip] for ip in amounts if self.total[ip]>100_000_000}

    def forget(self, ip):
        self.total.pop(ip,None)
        for _,bucket in self.samples:
            bucket.pop(ip,None)
