#!/usr/bin/env bash
# FLUX relay 0.1.0. Usage: bash install.sh --install DOMAIN HTTPS_PORT [PROBE_PATH]
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
if [[ ! -x /usr/bin/python3 ]]; then echo "Python 3.9+ is required."; exit 1; fi
exec /usr/bin/python3 -I -B -X utf8 - "$@" <<'FLUX_PYTHON_END'
# FLUX 0.1.0 · deploy the relay behind an existing Nginx HTTPS virtual host.
import fcntl, hashlib, http.client, json, os, re, shutil, socket, ssl
import stat, subprocess, sys, tempfile, time, signal
from pathlib import Path

DOMAIN = PORT = ORIGIN = PROBE = None
CONFROOT = Path("/etc/nginx")
BASE = Path("/opt/flux-relay")
STATE = Path("/var/lib/flux-relay")
SAVE = Path("/var/backups/flux-us")
SERVICE = "flux-relay.service"
CLI = Path("/usr/local/bin/fluxctl")
UNIT = Path("/etc/systemd/system") / SERVICE
ROUTE = BASE / "flux-location.conf"
NG = ["nginx"]
INCLUDE = "include %s;" % ROUTE
ENTRY = "    " + INCLUDE + "  # FLUX-US-v1\n"
TIMEOUT = 50

class Stop(Exception):
    pass
def require(ok, msg):
    if not ok:
        raise Stop(msg)
def configure(host, port, probe="/"):
    global DOMAIN, PORT, PROBE, ORIGIN
    host=host.lower()
    label=r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    require(0<len(host)<=253 and "." in host and
            all(re.fullmatch(label,s) for s in host.split(".")) and
            re.fullmatch(r"[a-z][a-z0-9-]*", host.split(".")[-1]),
            "域名格式不正确。只填域名，不含协议、端口或路径。")
    require(re.fullmatch(r"[0-9]{1,5}",port) and 1<=int(port)<=65535,"HTTPS 端口应在 1 到 65535 之间。")
    require(len(probe)<=512 and re.fullmatch(r"/[a-zA-Z0-9/_-]*",probe) and
            "//" not in probe and not probe.lower().startswith("/flux/"),
            "原站点检查路径应以 / 开头，不允许查询参数、网址或 /flux/ 下的路径。")
    DOMAIN, PORT, PROBE = host, int(port), probe
    ORIGIN = "https://%s:%d/flux" % (DOMAIN,PORT)

def say(msg):
    print(msg, flush=True)
def run(args, timeout=TIMEOUT):
    return subprocess.run([str(x) for x in args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
def system(*args):
    return run(["systemctl", *args]).returncode == 0
def sha(data):
    return hashlib.sha256(data).hexdigest()

# Read direct server directives only. Ignore braces inside comments, strings,
# variables and regex tokens. Never print or transmit nginx -T output.
def tokens(text):
    i=0
    while i<len(text):
        c=text[i]
        if c.isspace():
            i+=1
            continue
        if c=="#":
            end=text.find("\n",i)
            i=len(text) if end<0 else end+1
            continue
        if c in "{};":
            yield c,i,True
            i+=1
            continue
        start=i
        quote=None
        word=[]
        while i<len(text):
            c=text[i]
            if c=="\\" and i+1<len(text):
                word.extend([c,text[i+1]])
                i+=2
                continue
            if quote:
                if c==quote: quote=None
                else: word.append(c)
                i+=1
            elif c in ("'",'"'):
                quote=c
                i+=1
            elif c=="$" and text[i:i+2]==chr(36)+"{":
                end=text.find("}",i+2)
                require(end!=-1,"Nginx 变量格式不完整。")
                word.append(text[i:end+1])
                i=end+1
            elif c.isspace() or c in ";{}":
                break
            else:
                word.append(c)
                i+=1
        require(i>start and quote is None,"无法可靠解析 Nginx 配置。")
        yield "".join(word),start,False

def blocks(text):
    parents=[]
    word=[]
    result=[]
    for s,pos,syntax in tokens(text):
        if not syntax:
            word.append(s)
        elif s=="{":
            elem=(word,pos,[],[])
            if parents: parents[-1][3].append(word)
            parents.append(elem)
            word=[]
        elif s==";":
            if parents and word: parents[-1][2].append(word)
            word=[]
        else:
            require(parents and not word,"无法可靠识别 Nginx 配置块。")
            name,begin,fields,children=parents.pop()
            if name==["server"] and (not parents or parents[-1][0]==["http"]):
                result.append((begin,pos,fields,children))
            word=[]
    require(not parents and not word,"Nginx 文件包含跨文件或未闭合的块。")
    return result

def locate():
    r=run(NG+["-T"])
    require(r.returncode==0,"原有 Nginx 配置未通过检查。请先在服务器执行 nginx -t。")
    require(b"conflicting server name" not in r.stderr.lower(),
            "Nginx 报告重复的站点名称。没有选择目标站点。")
    parts=re.split(br"(?m)^# configuration file ([^\r\n]+):\r?\n",r.stdout)
    found=[]
    active={}
    for index in range(1,len(parts),2):
        path=Path(os.fsdecode(parts[index])).resolve()
        if not path.is_file() or path in active: continue
        raw=path.read_bytes()
        require(parts[index+1].rstrip(b"\r\n")==raw.rstrip(b"\r\n"),"配置在检查过程中发生了变化，请重试。")
        data=raw.decode("utf-8","surrogateescape")
        active[path]=data
        if DOMAIN not in data.lower() or "server_name" not in data: continue
        for _,end,fields,children in blocks(data):
            names=[n.lower().rstrip(".") for a in fields if a[0]=="server_name" for n in a[1:]]
            if DOMAIN not in names: continue
            listens=[x for x in fields if x[0]=="listen" and len(x)>1]
            if not any("ssl" in line[2:] and line[1].split(":")[-1]==str(PORT) for line in listens):
                continue
            require(path.is_relative_to(CONFROOT.resolve()),"匹配的站点位于 /etc/nginx 之外，未修改。")
            require(len(set(names))==1,"该 HTTPS 块还包含其他域名，未自动修改。")
            require(all(x[1].split(":")[-1]==str(PORT) for x in listens),
                    "该站点同时监听其他端口，未自动修改。")
            has=any(x==["include",str(ROUTE)] for x in fields)
            require(not any(x and x[0]=="location" and any("/flux" in y.lower() for y in x[1:]) for x in children),
                    "已有同名 location，请人工核对 /flux/。")
            found.append((path,data,end,has))
    require(len(found)==1,"需要唯一的 %s:%d HTTPS server 块，实际匹配 %d 个。未改动站点。"%(DOMAIN,PORT,len(found)))
    path,data,end,has=found[0]
    for p,contents in active.items():
        if p==ROUTE: continue
        if re.search(r"\blocation\s+[^{};\n]*?/flux(?:/|[\s'\";{]|$)",contents,re.I):
            raise Stop("检测到其他 /flux/ 路径，请先核实，未覆盖。")
        if str(ROUTE) in contents and (p!=path or not has or contents.count(str(ROUTE))!=1):
            raise Stop("检测到其他 FLUX 引用，未修改。")
    require(not has or ROUTE in active,"原有 FLUX 路径未生效。")
    require(ROUTE not in active or has,"其他站点已加载 FLUX 配置。")
    before=data.encode("utf-8","surrogateescape")
    if has: return path,before,before
    start=data.rfind("\n",0,end)+1
    insert_at=start if not data[start:end].strip() else end
    patch=("" if insert_at==start else "\n")+ENTRY
    updated=(data[:insert_at]+patch+data[insert_at:]).encode("utf-8","surrogateescape")
    return path,before,updated

def request(path, direct=False):
    # Use loopback only. TLS still validates both the trusted chain and the hostname.
    if direct:
        conn=http.client.HTTPConnection("127.0.0.1",18746,timeout=4)
    else:
        conn=http.client.HTTPSConnection(DOMAIN,PORT,timeout=6)
        sock=socket.create_connection(("127.0.0.1",PORT),timeout=5)
        try:
            conn.sock=ssl.create_default_context().wrap_socket(sock,server_hostname=DOMAIN)
        except BaseException:
            sock.close()
            raise
    try:
        conn.request("GET",path,headers={"User-Agent":"FLUX-setup/1","Connection":"close"})
        response=conn.getresponse()
        body=response.read(512)
        return response.status,body
    finally: conn.close()

def health(direct=False):
    try:
        status,body=request("/health" if direct else "/flux/health",direct)
        return status==200 and json.loads(body)=={"service":"FLUX","version":1}
    except (OSError,ValueError,http.client.HTTPException):return False

def service_state():
    targets={BASE/"relay.py":"relay.py",ROUTE:"flux-location.conf",CLI:"fluxctl",UNIT:SERVICE}
    if (BASE/".managed").is_file():
        for f,name in targets.items():
            require(f.is_file() and not f.is_symlink() and f.read_bytes()==BUNDLE[name].encode(),
                    "已有 FLUX 文件不属于本版本，保留原文件并停止。")
        if system("is-active","--quiet",SERVICE):
            require(health(True),"已有 FLUX 服务未通过本地检查，未覆盖。")
            return "running"
        state="stopped"
    else:
        for p in (BASE,STATE,UNIT,CLI):
            require(not os.path.lexists(p),"检测到同名文件或目录 %s，未覆盖。"%p)
        require(not system("is-active","--quiet",SERVICE),"存在未受本脚本管理的服务。")
        require(not system("cat",SERVICE),"已存在同名 systemd 单元。")
        for name in ("passwd","group"):
            require(run(["getent",name,"flux-relay"]).returncode==2,"已有同名系统账户或系统账户查询失败。")
        state="new"
    with socket.socket() as check:
        try: check.bind(("127.0.0.1",18746))
        except OSError: raise Stop("本机 18746 端口已占用，未改动。")
    return state

def start_service(state):
    if state=="running":return
    if state=="new":
        with tempfile.TemporaryDirectory(prefix="flux-install-",dir="/run") as tmp:
            for name,content in BUNDLE.items():
                (Path(tmp)/name).write_bytes(content.encode())
            r=run(["/bin/bash",Path(tmp)/"install.sh"],timeout=95)
            require(r.returncode==0,"FLUX 本地安装未完成。请检查 systemctl status flux-relay 和系统依赖。")
    else:
        require(system("enable","--now",SERVICE),"FLUX 服务启动失败。")
    for i in range(12):
        if health(True):return
        time.sleep(.35)
    raise Stop("FLUX 本机健康检查失败。")

def swap(path,expected,new):
    require(path.read_bytes()==expected,"检测到配置被其他操作更改，停止写入。")
    info=path.stat()
    require(info.st_nlink==1 and stat.S_ISREG(info.st_mode) and not path.is_symlink(),
            "站点文件不是独立常规文件。")
    fd,name=tempfile.mkstemp(prefix=".flux-",dir=str(path.parent))
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(new);f.flush()
            os.fchown(f.fileno(),info.st_uid,info.st_gid)
            os.fchmod(f.fileno(),stat.S_IMODE(info.st_mode))
            os.fsync(f.fileno())
        require(path.read_bytes()==expected,"站点被并发修改。")
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)

def backup(path,old,new):
    SAVE.mkdir(mode=0o700,parents=True,exist_ok=True)
    require(not SAVE.is_symlink() and SAVE.stat().st_uid==os.geteuid() and not SAVE.stat().st_mode&0o077,
            "备份目录权限不安全，未改动配置。")
    stamp=time.strftime("%Y%m%d-%H%M%S")
    loc=Path(tempfile.mkdtemp(prefix=stamp+"-",dir=str(SAVE)))
    (loc/"before.conf").write_bytes(old)
    (loc/"info.json").write_text(json.dumps({"path":str(path),"before":sha(old),"after":sha(new)}))
    say("备份已保存到 "+str(loc))
    return loc

def reload_site():
    require(run(NG+["-t"]).returncode==0,"nginx -t 未通过，未加载新配置。")
    require(system("reload","nginx"),"Nginx 重载失败。")

def confirm_route(previous):
    for _ in range(16):
        if health(False):
            require(request(PROBE)[0]==previous,"原站点检查路径返回状态发生变化。")
            return
        time.sleep(.32)
    raise Stop("本机 HTTPS 反代健康检查未通过。")

def apply(path,old,new,previous,state):
    saved=backup(path,old,new) if old!=new else None
    written=False
    was_enabled=state!="new" and system("is-enabled","--quiet",SERVICE)
    try:
        start_service(state)
        if old!=new:
            swap(path,old,new)
            written=True
            reload_site()
        confirm_route(previous)
    except BaseException:
        if written:
            say("验证失败，正在恢复原有站点。")
            swap(path,new,old)
            reload_site()
            say("原站点配置已恢复并重载。")
        if state!="running" and (BASE/".managed").is_file() and UNIT.is_file():
            if not system("stop",SERVICE):say("请核对 FLUX 服务是否已停止。")
            if not was_enabled:system("disable",SERVICE)
            say("已保留 FLUX 服务文件和数据库，未删除历史。")
        raise
    if saved:(saved/"ok").touch()
    say("通过本机 HTTPS 验证。原站点检查路径响应状态未变化。")

def revert(path,old):
    require(old.count(ENTRY.encode())==1,"没有唯一的 FLUX-US-v1 标记，未改动。")
    new=old.replace(ENTRY.encode(),b"",1)
    backup(path,old,new)
    swap(path,old,new)
    try:reload_site()
    except BaseException:
        swap(path,new,old)
        reload_site()
        raise
    say("已撤下新增的 /flux/ 路径。其他站点配置、FLUX 服务及数据均保留。")

def main(mode):
    require(os.geteuid()==0,"请在目标服务器上以 root 或 sudo 运行。")
    require(sys.version_info>=(3,9),"需要 Python 3.9 或更高版本；脚本不会升级系统。")
    try: import sqlite3
    except ImportError: raise Stop("需要系统 Python 的 sqlite3 模块。")
    require(Path("/run/systemd/system").is_dir(),"需要 systemd。")
    for cmd in ("nginx","systemctl","runuser","getent","useradd","install"):
        require(shutil.which(cmd),"未找到系统命令 "+cmd)
    require(system("is-active","--quiet","nginx"),"系统 Nginx 没有运行，未作修改。")
    with open("/run/flux-us.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        path,old,new=locate()
        say("匹配到 "+str(path)+" 中的 "+DOMAIN+":"+str(PORT))
        if mode=="--rollback":
            require(old==new,"尚未加载 FLUX 路径。")
            revert(path,old)
            return
        state=service_state()
        previous=request(PROBE)[0]
        require(previous<500,"原站点检查路径已返回服务器错误，未改动。")
        if old!=new:
            status,_=request("/flux/health")
            require(status in (404,410),"目标路径未返回 404/410，可能已被占用或受访问限制。未改动。")
        say("域名与证书校验通过。原站点检查路径 HTTP %d，服务状态 %s。"%(previous,state))
        if mode=="--check":
            if old==new:
                require(state=="running" and health(False),"已接入路径，但服务未通过 HTTPS 检查。请检查服务。")
            say("检查完成，未修改站点或服务。")
            return
        if mode=="--install":
            apply(path,old,new,previous,state)
        else:
            require(old==new and state=="running" and health(False),"服务或路径未就绪，请先安装。")
        say("两台手机分别验证这个地址："+ORIGIN+"/health")
        invite=run([CLI,"invite",ORIGIN])
        require(invite.returncode==0,"服务已安装，但未生成邀请。请运行 sudo fluxctl invite "+ORIGIN)
        say("以下一次性邀请仅粘贴至接收端 Receive 的第一个输入框，有效期 15 分钟。不要分享或截图。")
        print(invite.stdout.decode("ascii").strip(),flush=True)

def interrupted(signum, frame):
    raise Stop("收到中止信号。")

# Files from the verified FLUX 0.1.0 relay package, embedded verbatim.
BUNDLE = {
'relay.py': r'''#!/usr/bin/env python3
"""FLUX v1. Private, single-process ciphertext queue behind an HTTPS proxy."""
import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import threading
import time
from urllib.parse import urlsplit

INVITE_TTL = 900
PAIR_TTL = 900
QUEUE_TTL = 7 * 86400
CAPACITY = 2000
BATCH = 12
LONG_POLL = 20
DB = Path(os.environ.get("FLUX_DB", "./data/flux.sqlite"))
gate = threading.Condition()
quota = threading.BoundedSemaphore(32)
SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS invite(
 digest TEXT PRIMARY KEY, until_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rooms(
 id INTEGER PRIMARY KEY AUTOINCREMENT, reader TEXT UNIQUE NOT NULL,
 claim TEXT UNIQUE NOT NULL, writer TEXT UNIQUE, until_at INTEGER NOT NULL,
 paired INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS queue(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, room INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
 eid TEXT NOT NULL, body TEXT NOT NULL, at INTEGER NOT NULL, UNIQUE(room,eid)
);
CREATE INDEX IF NOT EXISTS fifo ON queue(room,seq);
CREATE INDEX IF NOT EXISTS age ON queue(at);
"""

def now():
    return int(time.time())

def digest(s):
    return hashlib.sha256(s.encode('ascii')).hexdigest()

def connect():
    db = sqlite3.connect(str(DB), timeout=5, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA secure_delete=ON")
    return db

def initialize():
    DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    db = connect()
    try:
        db.executescript(SCHEMA)
        purge(db)
    finally:
        db.close()

def purge(db):
    t = now()
    db.execute("DELETE FROM invite WHERE until_at<=?", (t,))
    db.execute("DELETE FROM rooms WHERE paired=0 AND until_at<=?", (t,))
    db.execute("DELETE FROM queue WHERE at<=?", (t-QUEUE_TTL,))

def invite():
    code = secrets.token_hex(16)
    db = connect()
    try:
        db.execute("INSERT INTO invite VALUES(?,?)", (digest(code),now()+INVITE_TTL))
        return code
    finally:
        db.close()

class Fail(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code
        super().__init__(code)

def checked(s, length=64):
    if not isinstance(s, str) or not re.fullmatch('[0-9a-f]{%d}' % length,s):
        raise Fail(400, 'invalid_field')
    return s

def one(db, sql, *values):
    return db.execute(sql,values).fetchone()

def transaction(db, path, token, d):
    hashed = digest(token)
    t = now()
    if path == 'create':
        reader, claim = checked(d.get('reader')), checked(d.get('claim'))
        if reader == claim:
            raise Fail(400,'invalid_pair')
        # A retried request for the same, still pending credentials is harmless.
        old = one(db,"SELECT * FROM rooms WHERE reader=? AND claim=? AND until_at>? AND paired=0",reader,claim,t)
        if old:
            return {'expires':old['until_at']}
        if not db.execute("DELETE FROM invite WHERE digest=? AND until_at>?",(hashed,t)).rowcount:
            raise Fail(403,'invite_invalid')
        db.execute("INSERT INTO rooms(reader,claim,until_at,created) VALUES(?,?,?,?)",(reader,claim,t+PAIR_TTL,t))
        return {'expires':t+PAIR_TTL}
    if path == 'claim':
        writer = checked(d.get('writer'))
        room = one(db,"SELECT * FROM rooms WHERE claim=? AND paired=0 AND until_at>?",hashed,t)
        if not room or (room['writer'] and room['writer']!=writer) or writer in (hashed,room['reader']):
            raise Fail(403,'claim_invalid')
        db.execute("UPDATE rooms SET writer=? WHERE id=?",(writer,room['id']))
        return {'expires':room['until_at']}
    room = one(db,"SELECT * FROM rooms WHERE (reader=? OR writer=?) AND (paired=1 OR until_at>?)",hashed,hashed,t)
    if room is None:
        raise Fail(401,'revoked')
    rid = room['id']
    receiving = hashed==room['reader']
    if path == 'status':
        return {'paired':bool(room['paired']), 'writer':room['writer'] or '', 'expires':room['until_at']}
    if path == 'revoke':
        db.execute("DELETE FROM rooms WHERE id=?", (rid,))
        return {}
    if (path == 'push') == receiving:
        raise Fail(403,'wrong_role')
    if path == 'approve':
        if not receiving or not room['writer'] or room['writer']!=checked(d.get('writer')):
            raise Fail(409,'wrong_peer')
        db.execute("UPDATE rooms SET paired=1 WHERE id=?", (rid,))
        return {'paired':True}
    if not room['paired']:
        raise Fail(409,'pending')
    if path == 'push':
        eid = checked(d.get('id'),32)
        body = d.get('box')
        if not isinstance(body,str) or len(body)>65536:
            raise Fail(400,'invalid_box')
        try:
            if len(base64.b64decode(body,validate=True)) < 29:
                raise ValueError()
        except ValueError:
            raise Fail(400, 'invalid_box')
        old = one(db,"SELECT body FROM queue WHERE room=? AND eid=?",rid,eid)
        if old:
            if old['body']!=body:
                raise Fail(409,'id_conflict')
            return {'stored':True}
        if one(db,"SELECT count(*) FROM queue WHERE room=?",rid)[0]>=CAPACITY:
            raise Fail(429,'queue_full')
        db.execute("INSERT INTO queue(room,eid,body,at) VALUES(?,?,?,?)",(rid,eid,body,t))
        return {'stored':True}
    if path == 'pull':
        rows = db.execute("SELECT eid AS id,body AS box FROM queue WHERE room=? AND at>? ORDER BY seq LIMIT ?",(rid,t-QUEUE_TTL,BATCH))
        return {'messages':[dict(row) for row in rows]}
    if path == 'ack':
        ids = d.get('ids')
        if not isinstance(ids,list) or not 1<=len(ids)<=BATCH:
            raise Fail(400,'invalid_ack')
        db.executemany("DELETE FROM queue WHERE room=? AND eid=?",[(rid,checked(e,32)) for e in ids])
        return {}
    raise Fail(404,'unknown')

def exchange(path, token, d):
    end = time.monotonic() + (LONG_POLL if path=='pull' and d.get('wait') is True else 0)
    with gate:
        while True:
            db = connect()
            try:
                db.execute("BEGIN IMMEDIATE")
                result = transaction(db,path,token,d)
                db.execute("COMMIT")
            except sqlite3.IntegrityError:
                raise Fail(409,'conflict')
            finally:
                db.close()
            if path in ('push','revoke'):
                gate.notify_all()
            left = end-time.monotonic()
            if path!='pull' or result['messages'] or left<=0:
                return result
            gate.wait(left)

class Handler(BaseHTTPRequestHandler):
    server_version = "FLUX"
    sys_version = ""
    def log_message(self, *args):
        pass
    def reply(self,status,d):
        content = json.dumps(d,separators=(',',':')).encode()
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(content)))
        self.send_header("Connection","close")
        self.end_headers()
        self.wfile.write(content)
    def do_GET(self):
        if self.path == '/health':
            self.reply(200,{'service':'FLUX','version':1})
        else:
            self.reply(404,{})
    def do_POST(self):
        try:
            m = re.fullmatch(r'/v1/(create|claim|approve|status|push|pull|ack|revoke)',self.path)
            if not m:
                raise Fail(404,'unknown')
            auth = re.fullmatch(r'Bearer ([a-f0-9]{32}|[a-f0-9]{64})',self.headers.get('Authorization',''))
            if not auth:
                raise Fail(401,'no_auth')
            n = int(self.headers.get('Content-Length','0'))
            if self.headers.get('Transfer-Encoding') or not 1<=n<=70000:
                raise Fail(413,'length')
            if self.headers.get_content_type()!='application/json':
                raise Fail(415,'json_only')
            data = json.loads(self.rfile.read(n).decode('utf-8'))
            if not isinstance(data, dict):
                raise Fail(400,'invalid_request')
            response = exchange(m[1], auth[1], data)
            status = 200
        except Fail as e:
            status,response = e.status,{'error':e.code}
        except (ValueError, RecursionError, ConnectionError, TimeoutError):
            status,response = 400,{'error':'invalid_request'}
        except sqlite3.Error:
            status,response = 503,{'error':'storage_unavailable'}
        self.reply(status,response)

class Server(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32
    def process_request(self, sock, addr):
        if not quota.acquire(blocking=False):
            self.shutdown_request(sock)
            return
        sock.settimeout(12)
        try:
            super().process_request(sock,addr)
        except BaseException:
            quota.release()
            raise
    def process_request_thread(self, sock, addr):
        try:
            super().process_request_thread(sock,addr)
        finally:
            quota.release()
    def handle_error(self, sock, addr):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            print("Request failed.", file=sys.stderr)

def maintenance():
    while True:
        time.sleep(60)
        try:
            db = connect()
            try:
                purge(db)
            finally:
                db.close()
        except sqlite3.Error:
            print("Storage cleanup failed.",file=sys.stderr)

def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest='action',required=True)
    serve = sub.add_parser('serve')
    serve.add_argument('--port',type=int,default=18746)
    create = sub.add_parser('invite')
    create.add_argument('--url',required=True)
    sub.add_parser('list')
    revoke = sub.add_parser('revoke')
    revoke.add_argument('id',type=int)
    args = p.parse_args()
    initialize()
    if args.action == 'serve':
        httpd=Server(('127.0.0.1',args.port),Handler)
        threading.Thread(target=maintenance,daemon=True).start()
        print("FLUX listening on loopback",args.port,flush=True)
        httpd.serve_forever()
    elif args.action=='invite':
        u = urlsplit(args.url)
        if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment or not re.fullmatch(r'[/a-zA-Z0-9_-]*',u.path):
            p.error('Provide a clean HTTPS base URL without a query or fragment.')
        print(args.url.rstrip('/')+'#'+invite())
    else:
        db = connect()
        try:
            if args.action == 'list':
                for room in db.execute("SELECT id,paired,created,(SELECT count(*) FROM queue WHERE room=rooms.id) AS waiting FROM rooms"):
                    print(dict(room))
            elif args.action=='revoke':
                print("Revoked:",db.execute("DELETE FROM rooms WHERE id=?",(args.id,)).rowcount)
        finally:
            db.close()

if __name__ == '__main__':
    main()
''',
'fluxctl': r'''#!/usr/bin/env bash
set -euo pipefail
if ((EUID!=0)); then echo "Use sudo fluxctl" >&2; exit 1; fi
export FLUX_DB=/var/lib/flux-relay/flux.sqlite
run(){ runuser -u flux-relay -- /usr/bin/env FLUX_DB="$FLUX_DB" /usr/bin/python3 -I -B /opt/flux-relay/relay.py "$@"; }
case "${1:-}" in
  invite) [ "$#" = 2 ] || { echo 'sudo fluxctl invite https://your.domain/flux'; exit 1; }
          run invite --url "$2";;
  list) run list;;
  revoke) [ "$#" = 2 ] || { echo 'sudo fluxctl revoke PAIR_ID'; exit 1; }
          run revoke "$2";;
  status) systemctl --no-pager status flux-relay.service;;
  *) echo 'Usage: sudo fluxctl {invite HTTPS_URL|list|revoke PAIR_ID|status}'; exit 2;;
esac
''',
'flux-location.conf': r'''# Put the include inside your existing HTTPS server block only.
location ^~ /flux/ {
    client_max_body_size 70k;
    client_body_buffer_size 72k;
    client_body_timeout 12s;
    proxy_pass http://127.0.0.1:18746/;
    proxy_http_version 1.1;
    proxy_set_header Host localhost;
    proxy_set_header Connection close;
    proxy_set_header Authorization $http_authorization;
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 40s;
    proxy_connect_timeout 5s;
    proxy_next_upstream off;
    access_log off;
}
''',
'flux-relay.service': r'''[Unit]
Description=FLUX notification relay
After=network.target

[Service]
Type=simple
WorkingDirectory=/var/lib/flux-relay
Environment=FLUX_DB=/var/lib/flux-relay/flux.sqlite
User=flux-relay
Group=flux-relay
StateDirectory=flux-relay
StateDirectoryMode=0700
ExecStart=/usr/bin/python3 -I -B /opt/flux-relay/relay.py serve --port 18746
Restart=on-failure
RestartSec=4
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
PrivateTmp=true
PrivateDevices=true
RestrictSUIDSGID=true
RestrictAddressFamilies=AF_UNIX AF_INET
TasksMax=60
MemoryMax=192M

[Install]
WantedBy=multi-user.target
''',
'install.sh': r'''#!/usr/bin/env bash
# Private relay installer. It never edits web-server, TLS or firewall configuration.
set -euo pipefail
cd "$(dirname "$0")"
if ((EUID!=0)); then echo 'Use sudo bash install.sh'; exit 1; fi
for cmd in systemctl runuser getent useradd install; do command -v "$cmd" >/dev/null || { echo "Missing $cmd"; exit 1; }; done
test -d /run/systemd/system || { echo 'This installer expects systemd'; exit 1; }
/usr/bin/python3 -I -B -c 'import sys,sqlite3;assert sys.version_info >= (3,9), "Python 3.9+ required"'
if [ ! -f /opt/flux-relay/.managed ]; then
    for path in /opt/flux-relay /var/lib/flux-relay /usr/local/bin/fluxctl /etc/systemd/system/flux-relay.service; do
        if [ -e "$path" ] || [ -L "$path" ]; then echo "Existing path $path, refusing to replace."; exit 1; fi
    done
    if getent passwd flux-relay >/dev/null || getent group flux-relay >/dev/null; then echo "Account flux-relay exists."; exit 1; fi
    /usr/bin/python3 -I -B -c "import socket; sock=socket.socket();sock.bind(('127.0.0.1',18746))" || { echo "Port 18746 is busy";exit 1; }
    useradd --system --user-group --no-create-home --home-dir /var/lib/flux-relay --shell /usr/sbin/nologin flux-relay
    install -d -m 0755 /opt/flux-relay
    touch /opt/flux-relay/.managed
fi
install -d -m 0700 -o flux-relay -g flux-relay /var/lib/flux-relay
install -m 0644 relay.py flux-location.conf /opt/flux-relay/
install -m 0755 fluxctl /usr/local/bin/fluxctl
install -m 0644 flux-relay.service /etc/systemd/system/flux-relay.service
systemctl daemon-reload
systemctl enable flux-relay.service
systemctl restart flux-relay.service
/usr/bin/python3 -I -B - <<'PY'
import time,urllib.request,json
for _ in range(15):
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://127.0.0.1:18746/health',timeout=2) as f:
            if json.load(f)['service']=='FLUX': break
    except Exception: pass
    time.sleep(.4)
else:raise SystemExit('FLUX health check failed. See journalctl -u flux-relay.service')
PY
echo 'FLUX is listening on 127.0.0.1:18746.'
echo 'Add the next line to the relevant HTTPS server block, then test and reload Nginx.'
echo 'include /opt/flux-relay/flux-location.conf;'
echo 'Generate a one-time invitation with sudo fluxctl invite https://your.domain/flux'
''',
}
if __name__=="__main__":
    os.umask(0o077)
    signal.signal(signal.SIGHUP,interrupted)
    signal.signal(signal.SIGTERM,interrupted)
    try:
        if len(sys.argv) not in (4,5) or sys.argv[1] not in ("--check","--install","--invite","--rollback"):
            raise Stop("用法：bash install.sh {--check|--install|--invite|--rollback} DOMAIN HTTPS_PORT [PROBE_PATH]")
        configure(*sys.argv[2:])
        main(sys.argv[1])
    except Stop as e:
        sys.exit("FLUX 已停止。"+str(e))
    except ssl.SSLCertVerificationError:
        sys.exit("站点证书校验未通过，未忽略证书错误。")
    except (OSError,subprocess.SubprocessError,http.client.HTTPException) as e:
        sys.exit("系统或连接错误。"+str(e)[:230])
FLUX_PYTHON_END
