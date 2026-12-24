"""VPS Guard service. Only nftables metadata and NIC counters are sampled."""
import collections
import contextlib
import datetime as dt
import json
import os
from pathlib import Path
import socket
import sqlite3
import threading
import time
import urllib.parse
import urllib.request

import firewall as fw
import audit

CONFIG = Path("/etc/vpsguard/config.json")
STATE = Path("/var/lib/vpsguard")
DEFAULT = dict(enabled=True, threshold=2.0, host_threshold=10.0, duration=60,
               allow=[], token="", chat="", name=socket.gethostname())
INTERVAL = 10


def config():
    return json.loads(CONFIG.read_text(encoding="utf8"))


def save(c):
    tmp = CONFIG.with_suffix(".tmp")
    with tmp.open("w", encoding="utf8") as f:
        os.chmod(tmp, 0o600)
        json.dump(c, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(CONFIG)


def database():
    db = sqlite3.connect(STATE / "guard.sqlite", timeout=15)
    audit.schema(db)
    db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, ts INTEGER, report TEXT);
        CREATE TABLE IF NOT EXISTS daily(day TEXT PRIMARY KEY, rx INTEGER, tx INTEGER);
        CREATE TABLE IF NOT EXISTS live(id INTEGER PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, until INTEGER);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER, msg TEXT);
        CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY AUTOINCREMENT,
            msg TEXT, next INTEGER, tries INTEGER);
    """)
    return db


@contextlib.contextmanager
def locked(db):
    # Serialize CLI mutations with sample processing and firewall maintenance.
    with db:
        db.execute("BEGIN IMMEDIATE")
        yield config()


def send(c, msg):
    if not c["token"]:
        return False
    params = {"chat_id": c["chat"], "text": msg[:3900]}
    if (CONFIG.parent/"fleet_ed25519").exists() and c["chat"].isdigit():
        from bot import alarm
        params["reply_markup"] = json.dumps(alarm("local",msg))
    body = urllib.parse.urlencode(params).encode()
    try:
        url = "https://api.telegram.org/bot" + c["token"] + "/sendMessage"
        with urllib.request.urlopen(url, data=body, timeout=6) as resp:
            return json.load(resp).get("ok") is True
    except Exception:
        # A URL exception can include the bot token.
        return False


def event(db, c, msg):
    now = int(time.time())
    print(msg, flush=True)
    db.execute("INSERT INTO events(ts,msg) VALUES(?,?)", (now, msg))
    db.execute("DELETE FROM events WHERE id <= (SELECT max(id)-3000 FROM events)")
    if c["token"]:
        text = f"VPS Guard | {c['name']}\n{time.strftime('%Y-%m-%d %H:%M:%S %Z')}\n{msg}"
        db.execute("INSERT INTO pending(msg,next,tries) VALUES(?,?,0)", (text, now))
        db.execute("DELETE FROM pending WHERE id <= (SELECT max(id)-200 FROM pending)")


def deliver(db):
    now = int(time.time())
    row = db.execute("SELECT id,msg,tries FROM pending WHERE next<=? ORDER BY id LIMIT 1",
                     (now,)).fetchone()
    if row:
        key, message, tries = row
        ok = send(config(), message)
        with db:
            if ok or tries >= 7:
                db.execute("DELETE FROM pending WHERE id=?", (key,))
            else:
                db.execute("UPDATE pending SET next=?,tries=tries+1 WHERE id=?",
                           (now + min(15 * 2**tries, 900), key))
        if not ok:
            print(f"Telegram 发送失败，尝试次数 {tries+1}/8", flush=True)


def notifier():
    with contextlib.closing(database()) as db:
        while True:
            try:
                deliver(db)
            except (OSError, ValueError, sqlite3.Error):
                print("通知服务读取失败，将重试", flush=True)
            time.sleep(2)


def stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def ban(db, c, ip, reason):
    ip = str(fw.addr(ip))
    if fw.protected(ip, c["allow"]):
        raise ValueError("该地址在保护范围内")
    if db.execute("SELECT 1 FROM bans WHERE ip=?", (ip,)).fetchone():
        raise ValueError("地址已封禁")
    seconds = int(c["duration"] * 60)
    until = int(time.time()) + seconds
    db.execute("INSERT INTO bans VALUES(?,?)", (ip, until))
    fw.apply(fw.entry(ip, seconds))
    event(db, c, f"⛔ {reason}\n来源 {ip} | 仅阻断非豁免 TCP/UDP 连入\n"
                 f"封禁 {c['duration']} 分钟，预计解封 {stamp(until)}")


def release(db, c, ip, why):
    if not db.execute("SELECT 1 FROM bans WHERE ip=?", (ip,)).fetchone():
        raise ValueError("地址未封禁")
    fw.unban(ip)
    db.execute("DELETE FROM bans WHERE ip=?", (ip,))
    event(db, c, f"✅ {why} {ip}")


def expire(db, c):
    for ip, in db.execute("SELECT ip FROM bans WHERE until<=?", (time.time(),)).fetchall():
        release(db, c, ip, "到期解封")


def total(interface):
    base = Path("/sys/class/net") / interface / "statistics"
    return tuple(int((base / f"{d}_bytes").read_text()) for d in ("rx", "tx"))


def record(db, rx, tx, today=None):
    today = today or dt.date.today()
    db.execute("""INSERT INTO daily VALUES(?,?,?) ON CONFLICT(day)
                  DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx""",
               (today.isoformat(), rx, tx))
    db.execute("DELETE FROM daily WHERE day<?", ((today-dt.timedelta(days=29)).isoformat(),))


def mbps(amount, seconds):
    return 8 * amount / seconds / 1_000_000


def rank(flows, seconds, n=12):
    return [[*key, round(mbps(amount, seconds), 4)]
            for key, amount in collections.Counter(flows).most_common(n) if amount > 0]


def display(rows):
    return "\n".join(f"{'连入' if d=='original' else '回包'} {ip} {port}/{proto} {speed:.3f} Mbps"
                     for d, proto, ip, port, speed in rows)


def delta(previous, current):
    return {k: v - previous.get(k, 0) if v >= previous.get(k, 0) else v
            for k, v in current.items()}


class Traffic:
    """Sum every observed byte before ranking. Bound memory under source churn."""
    def __init__(self):
        self.rx = self.elapsed = self.missing = 0
        self.by_ip = {key:collections.Counter() for key in
                      ("连入", "可封业务", "白名单连入", "豁免端口", "回包")}
        self.ports = collections.Counter()
        self.kernel = collections.Counter()
        self.saturated = False
        self.ident = None

    def add(self, c, rx, flows, seconds):
        self.rx += rx
        self.elapsed += seconds
        sizes = collections.Counter()
        for (direction, proto, ip, port), n in flows.items():
            if not n:
                continue
            sizes[direction,proto,":" in ip] += 1
            if direction == "reply":
                group = "回包"
            else:
                self.ports[f"{port}/{proto}"] += n
                if not fw.exempt(c,proto,port):
                    group = "白名单连入" if fw.protected(ip,c["allow"]) else "可封业务"
                else:
                    group = "豁免端口"
            for key in (["连入",group] if direction=="original" else [group]):
                bucket = self.by_ip[key]
                if len(bucket) >= 65536 and ip not in bucket:
                    # Make room for later large senders even during address churn.
                    self.saturated = True
                    self.by_ip[key] = bucket = collections.Counter(dict(bucket.most_common(32768)))
                bucket[ip] += n
        self.saturated |= max(sizes.values(),default=0) >= fw.LIMIT
        self.missing += rx - sum(flows.values())

    def report(self, limit=5):
        lines = [f"累计 {self.elapsed/60:.1f} 分钟 · 网卡 {self.rx/1e6:.2f} MB",
                 f"网卡与已归因差额 {self.missing/1e6:.2f} MB（含丢弃及统计口径差异）"]
        if self.saturated:
            lines.append("⚠️ 计数可能已满，排行不完整")
        if self.kernel:
            labels={"ssh":"22/TCP","proxy":"代理","reply":"回包","drop":"其中已丢弃"}
            lines.append("内核独立计数 "+" · ".join(f"{labels[k]} {n/1e6:.2f}MB"
                       for k,n in self.kernel.items() if k in labels))
        lines.append("连入端口 " + (" · ".join(f"{p} {n/1e6:.2f}MB"
                     for p,n in self.ports.most_common(5)) or "无"))
        for key,counts in self.by_ip.items():
            if not counts:
                continue
            lines.append(f"【{key}】{len(counts)} IP · {sum(counts.values())/1e6:.2f} MB")
            lines.extend(f"{ip}  {n/1e6:.2f} MB  {mbps(n,self.elapsed):.3f} Mbps"
                         for ip,n in counts.most_common(limit))
        if not self.by_ip["可封业务"]:
            lines.append("未发现可封业务来源，SSH、豁免端口与回包不封禁")
        return "\n".join(lines)

    def persist(self, db):
        now = int(time.time())
        if self.ident is None:
            self.ident = db.execute("INSERT INTO incidents(ts) VALUES(?)",
                                    (int(now-self.elapsed),)).lastrowid
            db.execute("DELETE FROM incidents WHERE id<=?", (self.ident-100,))
        db.execute("UPDATE incidents SET report=? WHERE id=?",
                   (f"统计至 {stamp(now)}\n"+self.report(20),self.ident))


def history(db, which="", short=False):
    if which=="list":
        return "\n".join(f"#{i} {stamp(t)} {s.splitlines()[1]}" for i,t,s in
                         db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 15")) or "暂无异常记录"
    row = (db.execute("SELECT * FROM incidents WHERE id=?",(int(which),)) if which else
           db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT 1")).fetchone()
    if not row:
        return "暂无异常记录（整机连续三分钟超标后生成）"
    i,t,report = row
    if short:
        sections = report.split("【")
        report = "【".join([sections[0]]+["\n".join(x.splitlines()[:6])+"\n" for x in sections[1:]])
    return f"异常 #{i} · 开始 {stamp(t)}\n{report}"


class Policy:
    def __init__(self):

        self.busy = 0
        self.traffic = Traffic()
        self.warned = {}

    def notify(self, db, c, key, msg):
        now = time.monotonic()
        if now - self.warned.get(key, -1000) >= 900:
            event(db, c, msg)
            self.warned[key] = now

    def minute(self, db, c, rx, flows, seconds=60, totals=None):
        now = time.monotonic()
        self.warned = {k: t for k, t in self.warned.items() if now-t < 900}
        speed = mbps(rx, seconds)
        self.busy = self.busy+1 if speed >= c["host_threshold"] else 0
        if self.busy:
            self.traffic.kernel.update(totals or {})
            self.traffic.add(c,rx,flows,seconds)
        elif self.traffic.elapsed:
            if self.traffic.ident:
                event(db,c,f"整机入站回落至 {speed:.2f} Mbps，异常 #{self.traffic.ident} 已归档")
            self.traffic = Traffic()
        if self.busy >= 3:
            self.traffic.persist(db)
            self.notify(db, c, "host", f"⚠️ 整机入站连续 {self.busy} 分钟超标，"
                        f"最近一分钟 {speed:.2f} Mbps · #{self.traffic.ident}\n" + self.traffic.report())


class Sampler:
    def __init__(self, c):
        self.reset(c)
        self.prev = fw.snapshot()
        self.nic = total(c["interface"])
        self.last = time.monotonic()

    def reset(self, c):
        self.policy = Policy()
        self.rolling = audit.Window()
        self.settings = c
        self.window = collections.Counter()
        self.kernel = collections.Counter()
        self.rx = self.seconds = self.samples = 0

    def sample(self, db, c):
        mapping = audit.sockets()
        c = dict(c,bypass=audit.exemptions(c,mapping))
        if c["bypass"] != self.settings.get("bypass"):
            fw.apply("\n".join(fw.skip_rules(c["bypass"]))+"\n")
        current = fw.snapshot()
        nic = total(c["interface"])
        now = time.monotonic()
        seconds = now - self.last
        flows = delta(self.prev, current)
        totals = delta(getattr(self.prev,"totals",{}),getattr(current,"totals",{}))
        self.kernel.update(totals)
        rx, tx = (max(0, a-b) for a, b in zip(nic, self.nic))
        missed = not (8 <= seconds <= 12) or any(a < b for a, b in zip(nic, self.nic))
        self.prev, self.nic, self.last = current, nic, now
        record(db, rx, tx)
        rows=[]
        amounts=collections.Counter()
        for (direction,proto,ip,port),n in flows.items():
            if n<=0:
                continue
            group=audit.category(c,direction,proto,ip,port)
            app,pid=audit.owner(mapping,direction,proto,ip,port)
            rows.append((group,ip,f"{port}/{proto}",app,pid,n))
            if group=="业务":
                amounts[ip]+=n
        audit.record(db,rx,tx,totals.get("drop",0),rows)
        live = dict(ts=time.time(), rx=mbps(rx, seconds), tx=mbps(tx, seconds),
                    top=rank(flows, seconds), entries=len(current),bypass=c["bypass"])
        db.execute("INSERT OR REPLACE INTO live VALUES(1,?)", (json.dumps(live),))
        expire(db, c)
        if missed or c != self.settings:
            self.reset(c)
            if missed:
                return
        if c["enabled"]:
            for ip,amount in self.rolling.feed(now,amounts).items():
                if not db.execute("SELECT 1 FROM bans WHERE ip=?",(ip,)).fetchone():
                    peak=max((r for r in rows if r[0]=="业务" and r[1]==ip),key=lambda r:r[-1])
                    ban(db,dict(c,duration=1440),ip,
                        f"自动阻断 24h · 近5分钟 {amount/1e6:.3f} MB · 本次主要端口 {peak[2]} {peak[3]} PID {peak[4]}")
                self.rolling.forget(ip)
        self.rx += rx
        self.window.update({key: amount for key, amount in flows.items() if amount})
        self.seconds += seconds
        self.samples += 1
        if self.samples == 6:
            self.policy.minute(db, c, self.rx, self.window, self.seconds,self.kernel)
            self.kernel.clear()
            self.window.clear()
            self.rx = self.seconds = self.samples = 0


def ready():
    target = os.environ.get("NOTIFY_SOCKET")
    if target:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"READY=1", "\0"+target[1:] if target.startswith("@") else target)


def daemon():
    from vpsguard import ssh_info
    ssh,_ = ssh_info()
    with contextlib.closing(database()) as db:
        with locked(db) as c:
            c["ssh_ports"]=sorted(ssh|set(c.get("ssh_ports",[])))
            c=dict(c,bypass=audit.exemptions(c,audit.sockets()))
            if not db.execute("SELECT 1 FROM live WHERE id=13").fetchone():
                # Never extend legacy proxy-only bans to unrelated services.
                db.execute("DELETE FROM bans")
                db.execute("INSERT INTO live VALUES(13,'v1.3')")
            fw.setup(c, db.execute("SELECT ip,until FROM bans").fetchall())
            sampler = Sampler(c)
        threading.Thread(target=notifier, daemon=True).start()
        ready()
        deadline = time.monotonic()
        while True:
            deadline += INTERVAL
            time.sleep(max(0, deadline - time.monotonic()))
            with locked(db) as c:
                c["ssh_ports"]=sorted(ssh|set(c.get("ssh_ports",[])))
                sampler.sample(db, c)
            if time.monotonic() - deadline > INTERVAL:
                deadline = time.monotonic()
