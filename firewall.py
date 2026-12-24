"""VPS Guard's dedicated, dual-stack nftables table."""
import ipaddress
import re
import socket
import subprocess
import time

TABLE = "vpsguard"
CHAIN = "vpsguard_ingress_v1"
LIMIT = 4096


def call(*args, data=None):
    p = subprocess.run(args, input=data, capture_output=True, text=True, timeout=12)
    if p.returncode:
        raise RuntimeError(p.stderr.strip() or f"{args[0]} exit {p.returncode}")
    return p.stdout


def addr(value):
    if "%" in value:
        raise ValueError("请勿带网卡后缀")
    return ipaddress.ip_address(value)


def protected(ip, networks):
    a = addr(ip)
    return a.is_loopback or a.is_unspecified or a.is_multicast or any(
        a in ipaddress.ip_network(n) for n in networks)


def exempt(c, proto, port):
    return port in c.get("bypass", {}).get(proto,[])


def rules(interface, ports, bypass=None):
    if not re.fullmatch(r"[\w.:-]{1,15}", interface, re.ASCII) or interface == "lo":
        raise ValueError("网卡名称无效")
    if not ports or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
        raise ValueError("无效端口")
    ports = ", ".join(map(str, sorted(set(ports))))
    lines = [f"add table inet {TABLE}",
             f"add chain inet {TABLE} {CHAIN} {{ type filter hook prerouting priority -151; policy accept; }}"]
    prefix = f'add rule inet {TABLE} {CHAIN} iifname "{interface}"'
    if bypass is not None:
        for transport in ("tcp","udp"):
            lines.append(f"add set inet {TABLE} skip_{transport} {{ type inet_service; }}")
        lines.extend(skip_rules(bypass))
    # Independent of per-peer table capacity. Count even dropped packets here.
    for label,match in [("ssh","ct direction original tcp dport 22"),
                        ("proxy",f"ct direction original tcp dport {{ {ports} }}"),
                        ("reply","ct direction reply")]:
        lines.append(f'{prefix} {match} counter comment "vg_{label}"')
    for version, proto in [(4, "ip"), (6, "ip6")]:
        typ = f"ipv{version}_addr"
        lines.append(f"add set inet {TABLE} ban{version} {{ type {typ}; flags timeout; size {LIMIT}; }}")
        # After connection tracking, before destination NAT. A drop is deliberately
        # independent of the accounting sets, even when a set reaches capacity.
        if bypass is None:
            lines.append(f"{prefix} ct direction original tcp dport {{ {ports} }} "
                         f"{proto} saddr @ban{version} counter drop")
        else:
            for transport in ("tcp","udp"):
                match = f"{transport} dport != @skip_{transport}"
                lines.append(f"{prefix} ct direction original {match} "
                             f"{proto} saddr @ban{version} counter drop")
        for direction, port in [("original", "dport"), ("reply", "sport")]:
            for l4 in ("tcp", "udp"):
                name = f"{direction}_{l4}{version}"
                lines.append(f"add set inet {TABLE} {name} {{ type {typ} . inet_service; "
                             f"flags dynamic,timeout; timeout 180s; size {LIMIT}; }}")
                lines.append(f"{prefix} ct direction {direction} meta l4proto {l4} "
                             f"update @{name} {{ {proto} saddr . {l4} {port} counter }}")
    return "\n".join(lines) + "\n"


def skip_rules(bypass):
    lines=[]
    for transport in ("tcp","udp"):
        ports=sorted(set(bypass.get(transport,[])))
        if any(type(p) is not int or not 1<=p<=65535 for p in ports):
            raise ValueError("豁免端口无效")
        lines.append(f"flush set inet {TABLE} skip_{transport}")
        if ports:
            lines.append(f"add element inet {TABLE} skip_{transport} {{ {', '.join(map(str,ports))} }}")
    return lines


def exists():
    if f"table inet {TABLE}" not in call("nft", "list", "tables").splitlines():
        return False
    if f"chain {CHAIN} {{" not in call("nft", "-t", "list", "table", "inet", TABLE):
        raise RuntimeError("同名 nftables 表不属于 VPS Guard，停止操作")
    return True


def apply(script):
    call("nft", "-c", "-f", "-", data=script)
    call("nft", "-f", "-", data=script)


def setup(config, bans):
    script = (f"delete table inet {TABLE}\n" if exists() else "")
    script += rules(config["interface"], config["ports"],config.get("bypass"))
    for ip, until in bans:
        seconds = int(until - time.time())
        if seconds > 0 and not protected(ip, config["allow"]):
            script += entry(ip, seconds)
    apply(script)


def remove():
    if exists():
        call("nft", "delete", "table", "inet", TABLE)


def entry(ip, seconds):
    a = addr(ip)
    return f"add element inet {TABLE} ban{a.version} {{ {a} timeout {int(seconds)}s }}\n"


def unban(ip):
    a = addr(ip)
    try:
        call("nft", "delete", "element", "inet", TABLE, f"ban{a.version}", "{", str(a), "}")
    except RuntimeError as exc:
        if "No such file or directory" not in str(exc):
            raise


def clear():
    apply("".join(f"flush set inet {TABLE} ban{v}\n" for v in (4, 6)))


# Jammy's nft JSON output may omit per-element counters. Use numeric display
# to avoid service name resolution, and refuse partially parsed snapshots.
def parse(output):
    result = {}
    names = re.findall(r"set ((?:original|reply)_(?:tcp|udp)[46]) \{([^}]*)", output)
    if len(names) != 8:
        raise RuntimeError("nftables 计数集合不完整")
    for name, body in names:
        direction, transport = name.split("_")
        if "elements = {" not in body:
            continue
        for element in body.split("elements = {", 1)[1].strip().rstrip(",").split(","):
            key = re.search(r"([0-9a-fA-F:.]+)\s+\.\s+(\d+)", element)
            count = re.search(r"\bbytes (\d+)", element)
            if not key or not count:
                raise RuntimeError("无法读取 nftables 流量计数")
            result[(direction, transport[:-1], str(addr(key[1])), int(key[2]))] = int(count[1])
    return result


class Snapshot(dict):
    pass


def snapshot():
    output = call("nft", "-nn", "list", "table", "inet", TABLE)
    result = Snapshot(parse(output))
    result.totals = {name:int(n) for n,name in re.findall(
        r'counter packets \d+ bytes (\d+) comment "vg_(\w+)"',output)}
    result.totals["drop"] = sum(map(int,re.findall(r"counter packets \d+ bytes (\d+) drop",output)))
    return result


def selftest():
    """Check actual packet processing inside a fresh network namespace only."""
    import os
    if os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        raise RuntimeError("自检需要隔离的网络命名空间")
    if exists():
        raise RuntimeError("自检环境必须为空")
    call("ip", "link", "set", "lo", "up")
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        host, port = server.getsockname()
        apply(rules("probe", [port]).replace('iifname "probe"', 'iifname "lo"'))
        with socket.create_connection((host, port), timeout=2) as client:
            with server.accept()[0] as peer:
                peer.settimeout(2)
                client.sendall(b"test")
                if peer.recv(4) != b"test":
                    raise RuntimeError("自检连接异常")
        data = snapshot()
        if not all(data.get((direction, "tcp", host, port)) for direction in ("original", "reply")):
            raise RuntimeError("本机不支持双向流量计数")
        apply(entry(host, 30))
        with socket.socket() as blocked:
            blocked.settimeout(0.3)
            try:
                blocked.connect((host, port))
            except socket.timeout:
                pass
            else:
                raise RuntimeError("自检封禁未生效")
        unban(host)
        with socket.create_connection((host, port), timeout=2):
            pass
    remove()
    print("隔离网络自检通过")
