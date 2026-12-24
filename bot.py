"""One private Telegram polling session per fleet."""
import datetime as dt
import json
import re
import secrets
import time
import urllib.request
import urllib.parse

import fleet as f
import guard as g

LABEL = dict(status="📊 实时监控",daily="📈 流量统计",top="🌍 来源排行",logs="📋 近期事件",
             traffic="今日账单",yesterday="昨日账单",iptop="累计 IP",porttop="端口流量",
             process="应用统计",unknown="未归属",blocked="已丢弃",
             heavy="📥 异常累计来源",history="异常历史",
             bans="🚫 封禁记录",list="📃 白名单",services="⚙ 服务状态",report="🖥 系统报告",
             enable="开启防护",disable="暂停并全部解封",ban="立即封禁",unban="解封",dayban="封禁24小时",
             allow="加入白名单",unallow="移出白名单",limits="修改阈值",restart="重启服务")
ASK = dict(ban="IP",unban="IP",dayban="IP",allow="IP 或 CIDR",unallow="IP 或 CIDR",
           limits="整机报警 Mbps、手动封禁分钟数，例如 10 60。自动封禁固定 100 MB/5分钟、24小时")


def button(label, data):
    return {"text":label,"callback_data":data}


def keyboard(items):
    return [items[i:i+2] for i in range(0,len(items),2)]


def api(c, method, **params):
    url = "https://api.telegram.org/bot"+c["token"]+"/"+method
    req = urllib.request.Request(url,data=json.dumps(params).encode(),headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(req,timeout=25) as r:
        data = json.load(r)
    if not data.get("ok"):
        raise RuntimeError("Telegram API error")
    return data["result"]


def incoming(c, update):
    cb = update.get("callback_query")
    msg = cb.get("message",{}) if cb else update.get("message",{})
    chat = msg.get("chat",{})
    user = (cb or msg).get("from",{})
    if (chat.get("type")!="private" or user.get("is_bot") or
        str(chat.get("id"))!=c["chat"] or str(user.get("id"))!=c["chat"] or
        not c["chat"].isdigit()):
        return None
    if not cb and abs(time.time()-msg.get("date",0))>120:
        return None
    return (cb.get("data","") if cb else msg.get("text","").strip()),cb


def alarm(name, msg):
    if "【可封业务】" in msg:
        rows=[]
        for ip in re.findall(r"^([0-9a-fA-F:.]+)  [\d.]+ MB",msg.split("【可封业务】",1)[1].split("【")[0],re.M)[:3]:
            if len(f"a:{name}:{ip}")<=64:
                rows.append([button("处理业务来源 "+ip,f"a:{name}:{ip}")])
        if rows:
            return {"inline_keyboard":rows}
    m = re.search(r"来源 ([0-9a-fA-F.:]+)",msg)
    if m:
        try:
            ip = f.validate("ban",m[1])
            if len(f"a:{name}:{ip}".encode())<=64:
                return {"inline_keyboard":[[button("处理来源 "+ip,f"a:{name}:{ip}")]]}
        except ValueError:
            pass
    return {"inline_keyboard":[[button("查看节点",f"node:{name}")]]}


class Panel:
    def __init__(self,c):
        self.c = c
        self.nodes = f.nodes()
        self.selected = ["local"]
        self.pending = {}
        self.prompt = None

    def say(self,text,rows=None):
        args = dict(chat_id=self.c["chat"],text=text[:3800])
        if rows:
            args["reply_markup"]={"inline_keyboard":rows}
        api(self.c,"sendMessage",**args)

    def choose(self,names):
        if not names or not all(n in self.nodes for n in names):
            raise ValueError()
        self.selected = list(dict.fromkeys(names))
        self.pending.clear()
        self.prompt = None

    def menu(self):
        rows = [[button("🔀 切换 / 批量选择","choose"),button("刷新状态","status")]]
        rows += keyboard([button(label,key) for key,label in LABEL.items()])
        self.say("🛡 VPS Guard · 当前目标\n"+", ".join(self.selected),rows)

    def show(self,names,op,arg=""):
        data=f.batch({n:self.nodes[n] for n in names},op,arg)
        part=""
        for name,info in data.items():
            line=f"【{name}】\n{info or '⚠️ 无法确认结果，请检查节点、参数和连接'}\n"
            if len(part)+len(line)>3400 and part:
                self.say(part)
                time.sleep(1.1)
                part=""
            part+=line[:3400]
        self.say(part,[[button("返回菜单","menu")]])

    def confirm(self,op,arg):
        arg=f.validate(op,arg)
        key=secrets.token_hex(10)
        self.pending={key:(time.monotonic()+90,tuple(self.selected),op,arg)}
        names=", ".join(self.selected)
        if len(names)>3000:
            self.pending.clear()
            raise ValueError("请分批操作")
        self.say(f"⚠️ 确认{LABEL[op]} {arg}？\n共 {len(self.selected)} 台\n{names}\n90 秒内有效",
                 [[button("确认执行","yes:"+key),button("取消","cancel")]])

    def handle(self,update):
        request=incoming(self.c,update)
        if not request:
            return
        text,cb=request
        if cb:
            try:
                api(self.c,"answerCallbackQuery",callback_query_id=cb["id"])
            except Exception:
                pass
        if text.startswith("/") or cb:
            self.prompt=None
        if cb and text.startswith("yes:"):
            item=self.pending.pop(text[4:],None)
            if not item or item[0]<time.monotonic():
                self.say("确认已失效，请重新选择")
                return
            _,names,op,arg=item
            print("管理员确认",op,arg,names,flush=True)
            self.show(names,op,arg)
            return
        self.pending.clear()
        if cb and text.startswith("a:"):
            _,name,ip=text.split(":",2)
            self.choose([name])
            ip=f.validate("ban",ip)
            self.say(f"{name} · {ip}",keyboard([button(LABEL[k],k+" "+ip)
                     for k in ("ban","dayban","allow","unban")])+[[button("来源排行","top")]])
            return
        if text in ("/start","/menu","menu","cancel"):
            if text=="/start":
                self.show(self.selected,"status")
            self.menu()
            return
        if text in ("choose","/nodes"):
            names=list(self.nodes)
            for i in range(0,len(names),40):
                self.say("选择节点，或发送 /use local hk1 hk2 自定义批量目标",
                         [[button("全选","/use all")]]+keyboard(
                             [button(n,"node:"+n) for n in names[i:i+40]]))
            return
        if text.startswith("node:") or text.startswith("/use "):
            names=[text[5:]] if text.startswith("node:") else text.split()[1:]
            self.choose(list(self.nodes) if names==["all"] else names)
            self.menu()
            return
        if self.prompt:
            op,until=self.prompt
            self.prompt=None
            if time.monotonic()>until:
                raise ValueError()
            arg=text
        else:
            op,_,arg=text.lstrip("/").partition(" ")
        if op in f.READ-{"alerts"}:
            if op in f.audit.COMMANDS:
                f.validate(op,arg)
            self.show(self.selected,op,arg)
        elif op in ASK and not arg:
            self.prompt=(op,time.monotonic()+120)
            self.say(f"{LABEL[op]} · 请输入{ASK[op]}")
        elif op=="restart" and not arg:
            self.say("选择服务",keyboard([button(n,"restart "+n) for n in f.UNITS]))
        elif op in f.WRITE:
            self.confirm(op,arg)
        else:
            self.menu()

    def scheduled(self,state):
        now=dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))
        if now.hour>=9 and state.get("day")!=str(now.date()):
            self.show(list(self.nodes),"report")
            state["day"]=str(now.date())
        if state.get("poll",0)+60>time.time():
            return
        state["poll"]=time.time()
        cursors=state.setdefault("cursors",{})
        def check(item):
            name,node=item
            try:
                return name,f.remote(name,node,"alerts",str(cursors.get(name,-1)))
            except Exception:
                return name,None
        with f.concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for name,response in pool.map(check,[(n,h) for n,h in self.nodes.items() if h]):
                if response is None:
                    continue
                try:
                    last,events=response
                    for ident,ts,msg in events:
                        if time.time()-ts<3600 and not msg.startswith("管理请求"):
                            self.say(f"【{name}】{g.stamp(ts)}\n{msg}",alarm(name,msg)["inline_keyboard"])
                        cursors[name]=int(ident)
                    cursors[name]=int(last)
                except (TypeError,ValueError,OverflowError,IndexError):
                    continue


def run():
    path=g.STATE/"bot.json"
    state=json.loads(path.read_text()) if path.exists() else {}
    def save():
        tmp=path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state))
        tmp.replace(path)
    panel=None
    while True:
        try:
            c=g.config()
            if not c["token"] or not c["chat"].isdigit():
                time.sleep(10)
                continue
            if panel is None or panel.c["token"]!=c["token"] or panel.c["chat"]!=c["chat"]:
                panel=Panel(c)
                identity=c["token"].split(":")[0]+":"+c["chat"]
                if state.get("identity")!=identity:
                    state={"identity":identity}
            updates=api(c,"getUpdates",offset=state.get("offset",0),timeout=10,
                        allowed_updates=["message","callback_query"])
            for update in updates:
                state["offset"]=update["update_id"]+1
                save()
                try:
                    panel.handle(update)
                except ValueError:
                    panel.say("参数或节点名无效，请重新选择 /menu")
            panel.scheduled(state)
            save()
        except Exception as exc:
            print("主控请求失败，将重试",type(exc).__name__,flush=True)
            time.sleep(5)
