import datetime as dt
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import firewall as fw
import guard as g
import vpsguard as cli

A = "192.0.2.8"
B = "2001:db8::7"
KEY = ("original", "tcp", A, 443)
MB = 1_000_000


class GuardTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enter_patch(patch.object(g, "STATE", Path(tmp.name)))
        self.enter_patch(patch.object(g, "CONFIG", Path(tmp.name)/"config.json"))
        self.fw = self.enter_patch(patch.object(fw, "apply"))
        self.enter_patch(patch("builtins.print"))
        self.c = dict(g.DEFAULT, interface="eth0", ports=[8443], token="test")
        self.enter_patch(patch.object(g.audit,"sockets",return_value={}))
        g.save(self.c)
        self.db = g.database()
        self.addCleanup(self.db.close)
        self.policy = g.Policy()

    def enter_patch(self, mock):
        result = mock.start()
        self.addCleanup(mock.stop)
        return result

    def minutes(self, n, flows=None, rx=0):
        for _ in range(n):
            self.policy.minute(self.db, self.c, rx, {KEY: 15*MB} if flows is None else flows)
        self.db.commit()

    def events(self):
        return self.db.execute("SELECT msg FROM events ORDER BY id").fetchall()

    def bans(self):
        return self.db.execute("SELECT ip FROM bans").fetchall()

    def test_threshold_and_ttl(self):
        self.burst({KEY:100*MB})
        self.assertFalse(self.bans())
        self.burst({KEY:100*MB+1})
        self.fw.assert_called_with(fw.entry(A,86400))
        with patch("guard.time.time",return_value=time.time()+86405),patch.object(fw,"unban"):
            g.expire(self.db,self.c)
        self.assertFalse(self.bans())

    def burst(self,flows):
        with patch.object(fw,"snapshot",side_effect=[{},flows]), patch.object(g,"total",return_value=(0,0)), patch("guard.time.monotonic",return_value=0) as clock:
            s=g.Sampler(self.c)
            clock.return_value=10
            s.sample(self.db,self.c)

    def test_window(self):
        w=g.audit.Window()
        self.assertFalse(w.feed(0,{A:99*MB}))
        self.assertFalse(w.feed(300,{A:2*MB}))
        self.assertEqual(w.feed(310,{A:99*MB}),{A:101*MB})

    def test_exempt(self):
        self.c["allow"]=[B]
        self.c["ports"]=[8443]
        self.burst({("original","tcp",A,8443):200*MB,("original","tcp",A,22):200*MB,
                    ("reply","tcp",A,443):200*MB,("original","udp",B,53):200*MB})
        self.assertFalse(self.bans())
        self.assertIn("豁免端口",g.audit.report(self.db,"traffic"))

    def test_v2bx_detection(self):
        mapping={("tcp",5000):{("V2bX","1")},("udp",5500):{("v2bx","2")},("tcp",2222):{("sshd","3")}}
        by=g.audit.exemptions(self.c,mapping)
        self.assertIn(5000,by["tcp"])
        self.assertIn(2222,by["tcp"])
        self.assertIn(5500,by["udp"])

    def test_only_selected_inbound_tcp(self):
        self.minutes(6, {("reply","tcp",A,443):500*MB, ("original","tcp",B,22):200*MB,
                         ("original","udp",A,443):200*MB}, rx=900*MB)
        self.assertFalse(self.bans())
        self.assertEqual(len(self.events()), 1)
        self.assertIn("回包", self.events()[0][0])

    def test_aggregate_ports_and_ipv6(self):
        self.burst({("original","tcp",B,9090):60*MB,("original","udp",B,9050):50*MB})
        self.assertEqual(self.bans(), [(B,)])
        self.assertIn("ban6", self.fw.call_args.args[0])

    def test_incident_full_window(self):
        self.minutes(1,{KEY:60*MB,("original","tcp",A,8443):40*MB},100*MB)
        self.minutes(2,{("original","tcp",B,22):40*MB,("reply","tcp",B,443):50*MB},90*MB)
        msg = self.events()[0][0]
        self.assertLess(msg.index(A),msg.index(B))
        self.assertIn("100.00 MB",msg)
        self.assertIn("22/tcp 80.00MB",msg)
        self.assertIn(A,msg.split("【可封业务】")[1].split("【")[0])
        self.minutes(1,{},0)
        self.assertIn("100.00 MB",g.history(self.db))
        self.assertIn("#1",g.history(self.db,"list"))
        self.minutes(3,{("original","tcp",B,22):80*MB},80*MB)
        self.assertNotIn(A,g.history(self.db))
        self.assertIn(A,g.history(self.db,"1"))
        self.assertFalse(self.bans())

    def test_incident_whitelist(self):
        self.c["allow"]=[A]
        self.minutes(5,{KEY:80*MB},80*MB)
        self.assertIn("未发现可封业务",g.history(self.db))
        self.assertFalse(self.bans())

    def test_allow_and_unblock(self):
        g.ban(self.db,self.c,A,"测试")
        self.db.commit()
        with patch.object(fw, "unban") as clear:
            cli.changes(self.db, "allow", ["192.0.2.0/24"])
            clear.assert_called_once_with(A)
        self.c = g.config()
        self.c["allow"].append("2001:db8::/32")
        self.minutes(6, {KEY:17*MB, ("original","tcp",B,443):200*MB})
        self.assertFalse(self.bans())

    def test_disable(self):
        g.ban(self.db,self.c,A,"测试")
        self.db.commit()
        with patch.object(fw,"exists",return_value=True):
            cli.changes(self.db,"disable",[])
        self.assertIn("flush set", self.fw.call_args.args[0])
        self.c = g.config()
        self.minutes(6)
        self.assertFalse(self.bans())

    def test_daily(self):
        day = dt.date(2026, 1, 1)
        for n in range(50):
            g.record(self.db, 10, 90, day + dt.timedelta(days=n))
        g.record(self.db, 20, 30, day + dt.timedelta(days=49))
        count, rx, tx = self.db.execute("SELECT count(*),sum(rx),sum(tx) FROM daily").fetchone()
        self.assertEqual((count,rx,tx),(30,320,2730))

    def test_retry(self):
        with self.db:
            g.event(self.db, self.c, "告警")
        with patch("guard.send", side_effect=[False, True]) as send:
            g.deliver(self.db)
            g.deliver(self.db)
            self.assertEqual(send.call_count,1)
            with patch("guard.time.time",return_value=time.time()+20):
                g.deliver(self.db)
            self.assertEqual(send.call_count,2)
            self.assertEqual(self.db.execute("SELECT count(*) FROM pending").fetchone()[0],0)

    def test_bot_failure_and_success(self):
        with patch("urllib.request.urlopen",side_effect=OSError("no network")):
            self.assertFalse(g.send(self.c,"test"))
        with patch("urllib.request.urlopen") as url:
            url.return_value.__enter__.return_value.read.return_value=b'{"ok":true}'
            self.assertTrue(g.send(self.c, "正常"))
            self.assertNotIn(b"test",url.call_args.kwargs["data"])

    def test_sample_windows(self):
        values = [{KEY: i*3500000} for i in range(31)]
        with patch.object(fw,"snapshot",side_effect=values), patch.object(g,"total",return_value=(0,0)), \
             patch("guard.time.monotonic",return_value=0) as clock:
            s = g.Sampler(self.c)
            for i in range(30):
                clock.return_value += 10
                s.sample(self.db,self.c)
        self.assertEqual(self.bans(),[(A,)])

    def test_missing_sample_breaks_streak(self):
        values = [{KEY: i*3000000} for i in range(32)]
        with patch.object(fw,"snapshot",side_effect=values), patch.object(g,"total",return_value=(0,0)), \
             patch("guard.time.monotonic",return_value=0) as clock:
            s = g.Sampler(self.c)
            for i in range(31):
                clock.return_value += 30 if i == 24 else 10
                s.sample(self.db,self.c)
        self.assertFalse(self.bans())
        self.assertEqual(s.rolling.total[A],18*MB)

    def test_host_threshold_and_cooldown(self):
        self.minutes(2,{},75*MB)
        self.assertFalse(self.events())
        self.minutes(1,{},75*MB-1)
        self.minutes(2,{},75*MB)
        self.assertFalse(self.events())
        self.minutes(4,{},75*MB)
        self.assertEqual(len(self.events()),1)
        self.assertFalse(self.bans())

    def test_config_and_ban_restoration(self):
        with patch.object(fw,"exists",return_value=True), patch("firewall.time.time",return_value=1000):
            self.c["allow"] = ["2001:db8::/32"]
            fw.setup(self.c,[(A,1500),(B,2000),("192.0.2.1",999)])
        script = self.fw.call_args.args[0]
        self.assertEqual(script.count("add element"),1)
        self.assertIn(fw.entry(A,500),script)

    def test_ssh_detection(self):
        def fake(*args):
            if args[0]=="sshd":
                return "port 2200"
            if args[1]=="-Hlnpt":
                return 'LISTEN 0 128 *:2201 *:* users:(("sshd",pid=50,fd=3))'
            return ""
        with patch.object(fw,"call",side_effect=fake), patch("os.getppid",return_value=1), \
             patch.dict("os.environ",{"SSH_CONNECTION":f"{A} 50000 192.0.2.10 2202"}):
            self.assertEqual(cli.ssh_info(),({22,2200,2201,2202},[A]))

    def test_nft_parse(self):
        output = ""
        for v in (4,6):
            for proto in ("tcp","udp"):
                for d in ("original","reply"):
                    output += f"set {d}_{proto}{v} {{\n flags dynamic,timeout\n"
                    if v==6:
                        output+=f"elements = {{ {B} . 443 expires 1m counter packets 70 bytes 5076 }}\n"
                    output += "}\n"
        self.assertEqual(fw.parse(output)[("reply","tcp",B,443)],5076)
        with self.assertRaises(RuntimeError):
            fw.parse(output.replace("bytes","oops"))

    def test_rules_and_input(self):
        rules = fw.rules("ens3", [443])
        self.assertNotIn("flush ruleset",rules)
        self.assertEqual(rules.count("counter drop"), 2)
        for line in rules.splitlines():
            if "drop" in line:
                self.assertIn("ct direction original tcp dport { 443 }",line)
        for raw in ("22,443","2222","65536","0","abc"):
            with self.assertRaises(ValueError):
                cli.choose_ports(raw,{22,2222})
        with self.assertRaises(ValueError):
            fw.rules('e";drop', [443])
        with self.assertRaises(ValueError):
            fw.entry("x; flush ruleset", 100)


if __name__ == "__main__":
    unittest.main()
