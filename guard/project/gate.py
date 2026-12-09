import asyncio
import json
import os
import time
from pathlib import Path

NAMES=("环境外出站","代理连接","DNS","系统时区与语言","浏览器时区与语言","宿主管理接口","代理故障断网","UDP","IPv6","美国出口一致性")
PORT=18411
def compact_footer():
    try:
        cols, rows = os.get_terminal_size(1)
        return 0 < rows <= 20 or 0 < cols < 56
    except OSError:
        return False

def short_status(items):
    total=len(NAMES)
    passed=sum(not reason for reason in items)
    if passed==total: return "允许放行", "32", f"{passed}/{total}"
    pending=passed==0 and len(set(items))==1
    return ("警告" if pending else "不符合"), ("33" if pending else "31"), f"{passed}/{total}"

def empty(reason):
    return [reason]*len(NAMES)

def summary(items):
    missing=[f"{i+1}.{name}（{why}）" for i,(name,why) in enumerate(zip(NAMES,items)) if why]
    return (f"允许放行 {len(NAMES)}/{len(NAMES)}" if not missing else f"不符合 {len(NAMES)-len(missing)}/{len(NAMES)}  "+"；".join(missing))

class Monitor:
    def __init__(self,restrict):
        self.restrict=restrict
        self.items=empty("未验证")
        self.lock=asyncio.Lock()
        self.checked=0
        self.refresh=None

    async def check(self):
        async with self.lock:
            self.items=empty("正在检测")
            p=await asyncio.create_subprocess_exec("/usr/bin/python3","-I","/opt/guard/measure.py",
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,preexec_fn=self.restrict)
            try:
                output,_=await asyncio.wait_for(p.communicate(),28)
                values=json.loads(output)
                if p.returncode or not isinstance(values,list) or len(values)!=len(NAMES) or not all(isinstance(x,str) for x in values):
                    raise ValueError()
                self.items=values
            except Exception:
                if p.returncode is None:
                    p.kill(); await p.wait()
                self.items=empty("未取得完整检测报告")
            self.checked=time.monotonic()
            return self.items

    async def handle(self,r,w):
        try:
            action=await asyncio.wait_for(r.readline(),2)
            if action==b"check\n":
                items=await self.check()
            elif action in (b"status\n",b"footer\n"):
                if time.monotonic()-self.checked>=60 and not self.lock.locked() and (self.refresh is None or self.refresh.done()):
                    self.refresh=asyncio.create_task(self.check())
                    self.items=empty("正在检测")
                items=self.items
            else:
                return
            reply={"items":items,"compact":compact_footer()} if action==b"footer\n" else items
            w.write(json.dumps(reply).encode()+b"\n")
            await w.drain()
        finally:
            w.close()
