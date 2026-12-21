import time
import unittest
from unittest.mock import patch
import bot
import fleet


class BotTests(unittest.TestCase):
    def setUp(self):
        self.c = {"chat":"123","token":"123:test"}
        with patch("fleet.nodes",return_value={"local":None,"hk1":{},"hk2":{}}):
            self.p = bot.Panel(self.c)
        self.api = self.mock("bot.api")
        self.batch = self.mock("fleet.batch")
        self.batch.return_value={"local":"正常","hk1":None}

    def mock(self,name):
        m=patch(name)
        self.addCleanup(m.stop)
        return m.start()

    def msg(self,text,cb=False,who=123,kind="private",age=0):
        msg={"date":time.time()-age,"chat":{"type":kind,"id":123},"from":{"id":who},"text":text}
        if cb:
            return self.p.handle({"callback_query":{"message":msg,"from":{"id":who},"id":"1","data":text}})
        self.p.handle({"message":msg})

    def test_denied(self):
        self.msg("/status",who=321)
        self.msg("/status",kind="group")
        self.msg("status",True,who=321)
        self.msg("/status",age=130)
        self.api.assert_not_called()
        self.batch.assert_not_called()

    def test_selection(self):
        self.msg("/use hk1 hk2")
        self.msg("/status")
        self.batch.assert_called_once_with({"hk1":{},"hk2":{}},"status","")
        self.assertIn("无法确认",self.api.call_args.kwargs["text"])

    def test_confirm_once(self):
        self.msg("/use all")
        self.msg("/disable")
        self.batch.assert_not_called()
        key = next(iter(self.p.pending))
        self.msg("yes:"+key,True,who=12)
        self.batch.assert_not_called()
        self.msg("yes:"+key,True)
        self.msg("yes:"+key,True)
        self.batch.assert_called_once_with(self.p.nodes,"disable","")

    def test_cancel_and_expire(self):
        self.msg("/ban 192.0.2.3")
        key=next(iter(self.p.pending))
        self.msg("cancel",True)
        self.msg("yes:"+key,True)
        self.msg("/restart xray")
        key=next(iter(self.p.pending))
        with patch("time.monotonic",return_value=10**11):
            self.msg("yes:"+key,True)
        self.batch.assert_not_called()

    def test_button(self):
        data=bot.alarm("hk1","来源 2001:db8::1 代理入站预警")["inline_keyboard"][0][0]["callback_data"]
        self.msg(data,True)
        self.msg("dayban 2001:db8::1",True)
        self.assertEqual(next(iter(self.p.pending.values()))[1:],(("hk1",),"dayban","2001:db8::1"))

    def test_limits(self):
        self.msg("limits",True)
        self.msg("3 12 45")
        self.assertEqual(next(iter(self.p.pending.values()))[-1],"3.0 12.0 45")

    def test_input(self):
        for op,arg in [("restart","sshd"),("limits","nan 1 1"),("shell","whoami"),("ban","xx"),
                       ("restart","xray;id"),("allow","wrong"),("disable","unexpected")]:
            with self.assertRaises(ValueError):
                fleet.validate(op,arg)

    def test_daily_once(self):
        self.p.nodes={"local":None}
        state={}
        with patch("bot.dt.datetime") as clock:
            clock.now.return_value.hour=9
            self.p.scheduled(state)
            self.p.scheduled(state)
            self.batch.assert_called_once()
