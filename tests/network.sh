#!/bin/bash
set -euo pipefail
ip link set lo up
ip netns add client
ip link add wan0 type veth peer name peer0 netns client
ip addr add 192.0.2.1/24 dev wan0
ip addr add 2001:db8::1/64 dev wan0 nodad
ip link set wan0 up
ip -n client addr add 192.0.2.2/24 dev peer0
ip -n client addr add 2001:db8::2/64 dev peer0 nodad
ip -n client link set peer0 up
ip -n client link set lo up
trap 'ip netns del client' EXIT
python3 - <<'PY'
import firewall as f
import subprocess, socket
config = dict(interface="wan0", ports=[1443], allow=[])
f.setup(config, [])
f.setup(config, [])
for family,host,peer in [(socket.AF_INET,"192.0.2.1","192.0.2.2"),(socket.AF_INET6,"2001:db8::1","2001:db8::2")]:
    def check(port, allowed):
        with socket.socket(family) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host,port))
            s.listen()
            cmd = f"import socket; s=socket.create_connection(('{host}',{port}),1); s.sendall(b'x'*1024)"
            r = subprocess.run(["ip","netns","exec","client","python3","-c",cmd],capture_output=True)
            assert (r.returncode == 0) == allowed, r
            if allowed:
                with s.accept()[0] as c:
                    assert c.recv(1024)
    check(1443,True)
    f.apply(f.entry(peer,60))
    check(1443,False)
    check(2222,True)
    f.unban(peer)
    check(1443,True)
    cmd = f"import socket; s=socket.socket({int(family)},socket.SOCK_DGRAM); s.bind(('{peer}',3456)); s.settimeout(4); d,a=s.recvfrom(10); s.sendto(b'y'*1000,a)"
    p = subprocess.Popen(["ip","netns","exec","client","python3","-c",cmd])
    with socket.socket(family,socket.SOCK_DGRAM) as s:
        s.settimeout(.2)
        for _ in range(15):
            s.sendto(b'hi',(peer,3456))
            try:
                assert s.recv(1024)
                break
            except socket.timeout:
                pass
    assert p.wait()==0
    print(f.call("nft","-nn","list","table","inet","vpsguard"))
    data=f.snapshot()
    assert data.totals["proxy"] >= 2048 and data.totals["drop"] > 0
    assert data.totals["reply"] >= 1000
    assert data[("original","tcp",peer,1443)] >= 2048
    assert data[("reply","udp",peer,3456)] >= 1000
    f.setup(dict(config,bypass={"tcp":[22,2222],"udp":[5000]}),[])
    f.apply(f.entry(peer,60))
    check(1443,False)
    check(2222,True)
    for port,allowed in [(5000,True),(5001,False)]:
        with socket.socket(family,socket.SOCK_DGRAM) as udp:
            udp.bind((host,port))
            udp.settimeout(.4)
            cmd=f"import socket; socket.socket({int(family)},socket.SOCK_DGRAM).sendto(b'x',('{host}',{port}))"
            subprocess.run(["ip","netns","exec","client","python3","-c",cmd],check=True)
            try:
                assert udp.recv(1)==b'x' and allowed
            except socket.timeout:
                assert not allowed
    f.unban(peer)
f.clear()
f.remove()
assert not f.exists()
PY
