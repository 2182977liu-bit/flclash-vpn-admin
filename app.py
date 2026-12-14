#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
flclash-vpn-admin —— 基于 s-ui / sing-box 的轻量 VPN 管理台（开源版）

功能：管理员登录（防爆破）、创建用户（共享端口 / 不限速 / 独立流量与有效期）、
生成 FlClash 订阅与二维码、到期自动清理、客户端安装包免登录下载（并发保护）。

线路：Hysteria2(UDP 443) + VLESS+Reality(TCP 443) + 可选 Cloudflare CDN 回源(TCP 2053)。
所有部署参数通过 config.json 或同名大写环境变量配置，代码内不含任何真实服务器信息。

License: MIT
"""
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import string
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime

import qrcode
from fastapi import FastAPI, Request, Response, Form
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse, StreamingResponse

# ---------------- 配置 ----------------
# 优先级：环境变量 > config.json > 下面的默认值。示例见 config.example.json。
_CONF_PATH = os.environ.get("VPNADMIN_CONFIG",
                            os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json"))
_CONF = {}
if os.path.exists(_CONF_PATH):
    with open(_CONF_PATH, encoding="utf-8") as _f:
        _CONF = json.load(_f)


def cfg(key, default):
    return os.environ.get(key.upper(), _CONF.get(key, default))


BASE = cfg("base", "/opt/vpnadmin")
SUI_DB = cfg("sui_db", "/usr/local/s-ui/db/s-ui.db")
ADMIN_DB = os.path.join(BASE, "admin.db")
CRED_FILE = os.path.join(BASE, "admin_credentials.txt")
SERVER_IP = cfg("server_ip", "203.0.113.10")   # 演示用文档 IP；部署时改为你的服务器公网 IP
PIN = cfg("pin_sha256", "")                    # Hysteria2 自签证书 SHA256 pin（base64），留空则不下发
TLS_CERT = cfg("tls_cert", "")                 # 留空则以 HTTP 启动，建议前置反向代理或加 --domain 自动签证
TLS_KEY = cfg("tls_key", "")
PORT = int(cfg("port", 8443))
MAX_DAYS = 3650      # 有效天数上限（10 年），避免出现 99999 天这种难看的值；0 表示永久
MAX_GB = 10240      # 流量配额上限 10 TB
SESSION_SECRET = os.path.join(BASE, ".session_secret")
SESSION_HOURS = 12
# 管理台/订阅的对外地址。一键部署无域名时为 http://IP:8443；有域名时建议 https://域名（经 CF 回源 8443）。
ADMIN_HOST = cfg("admin_host", "admin.example.com")
PUBLIC_BASE = cfg("public_base", f"https://{ADMIN_HOST}")
NODE_REGION = cfg("node_region", "直连")   # 订阅里直连节点的地域备注

# 客户端下载（登录页免登录）
DL_DIR = os.path.join(BASE, "downloads")
GH_BASE = "https://github.com/chen08209/FlClash/releases/download/v0.8.93"
CLIENTS = [
    ("FlClash-0.8.93-windows-amd64-setup.exe", "Windows", "安装版 · x64"),
    ("FlClash-0.8.93-macos-arm64.dmg", "macOS", "Apple 芯片"),
    ("FlClash-0.8.93-macos-amd64.dmg", "macOS", "Intel 芯片"),
    ("FlClash-0.8.93-android-arm64-v8a.apk", "Android", "arm64 主流机型"),
    ("FlClash-0.8.93-linux-amd64.AppImage", "Linux", "AppImage · x64"),
]
DL_MAX_LOCAL = 2  # 服务器最多同时承载的下载数，达到后新下载重定向到 GitHub
_dl_active = 0
_dl_lock = threading.Lock()

# ---------------- 工具 ----------------
def dec(x):
    return x.decode() if isinstance(x, bytes) else x


def sui():
    c = sqlite3.connect(SUI_DB, timeout=15)
    return c


def adb():
    c = sqlite3.connect(ADMIN_DB, timeout=15)
    c.row_factory = sqlite3.Row
    return c


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 120000).hex()
    return salt, h


def secret():
    if not os.path.exists(SESSION_SECRET):
        with open(SESSION_SECRET, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(SESSION_SECRET, 0o600)
    return open(SESSION_SECRET).read().strip()


def sign(data):
    return hmac.new(secret().encode(), data.encode(), hashlib.sha256).hexdigest()


def make_session(username):
    exp = str(int(time.time()) + SESSION_HOURS * 3600)
    payload = f"{username}|{exp}"
    return base64.urlsafe_b64encode(payload.encode()).decode() + "." + sign(payload)


def check_session(token):
    try:
        b64, sig = token.rsplit(".", 1)
        payload = base64.urlsafe_b64decode(b64.encode()).decode()
        if not hmac.compare_digest(sign(payload), sig):
            return None
        username, exp = payload.rsplit("|", 1)
        if int(exp) < time.time():
            return None
        return username
    except Exception:
        return None


def restart_sui():
    """热重载 sing-box 核心：s-ui 进程保留，仅 reload 核心，秒级完成。
    比整进程重启快得多（瞬断从约 5 秒降到约 1 秒）。找不到进程则回退整进程重启。"""
    r = subprocess.run(["pgrep", "-f", "s-ui/sui"], capture_output=True, text=True)
    pid = r.stdout.strip().split()
    if pid:
        subprocess.run(["kill", "-HUP", pid[0]], check=False)
        time.sleep(2)
    else:
        subprocess.run(["systemctl", "restart", "s-ui"], check=False)
        time.sleep(5)


# 所有用户共享 Hysteria2 UDP 443；只按账号限制流量和有效期，不设置速率。
HY2_TAG = "company-hy2-shared"
HY2_PORT = 443

# ---------------- VLESS + Reality（TCP 443 直连） ----------------
# 国内运营商（尤其移动）常对国际 UDP 限速/封锁，Hysteria2 会 timeout；
# 因此在 TCP 443 上再提供一条 VLESS+Reality 线路，客户端自动选择可用协议。
REALITY_TAG = "vless-reality-443"
REALITY_SNI = cfg("reality_sni", "www.microsoft.com")   # 伪装目标：真实存在的境外大站
REALITY_FILE = os.path.join(BASE, "reality.json")

# CDN 线路（可选）：VLESS + WebSocket + TLS，监听 2053，由 Cloudflare 回源。
# 手机连 Cloudflare 的 443（运营商不会封），Cloudflare 再回源到本机 2053。
# 未配置 cdn_host 时整条 CDN 线路不生成，订阅里只有直连两条。
CDN_TAG = "vless-ws-cdn-2053"
CDN_HOST = cfg("cdn_host", "")
CDN_PORT = int(cfg("cdn_port", 2053))
CDN_WS_PATH = cfg("cdn_ws_path", "/cdn-ws")
CDN_ENABLED = bool(CDN_HOST)


def reality_keys():
    """读取（首次自动生成）Reality X25519 密钥对；需要 cryptography，优先当前解释器，回退系统 python。"""
    if os.path.exists(REALITY_FILE):
        return json.load(open(REALITY_FILE))
    code = (
        "from cryptography.hazmat.primitives.asymmetric import x25519;"
        "from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat;"
        "import base64;k=x25519.X25519PrivateKey.generate();"
        "b=lambda x:base64.urlsafe_b64encode(x).decode().rstrip('=');"
        "print(b(k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())),"
        "b(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)))")
    for py in (sys.executable, "/usr/bin/python3"):
        try:
            priv, pub = subprocess.check_output([py, "-c", code], stderr=subprocess.DEVNULL).decode().split()
            break
        except Exception:
            continue
    else:
        raise RuntimeError("生成 Reality 密钥需要 cryptography：pip install cryptography")
    d = {"private_key": priv, "public_key": pub, "short_id": secrets.token_hex(4)}
    with open(REALITY_FILE, "w") as f:
        json.dump(d, f)
    os.chmod(REALITY_FILE, 0o600)
    return d


def reality_tls():
    """返回 (服务端 tls 对象, 客户端 tls 对象)"""
    k = reality_keys()
    srv = {"enabled": True, "server_name": REALITY_SNI, "alpn": ["h2", "http/1.1"],
           "reality": {"enabled": True, "handshake": {"server": REALITY_SNI, "server_port": 443},
                       "private_key": k["private_key"], "short_id": [k["short_id"]]}}
    cli = {"enabled": True, "server_name": REALITY_SNI, "utls": {"enabled": True, "fingerprint": "chrome"},
           "reality": {"enabled": True, "public_key": k["public_key"], "short_id": k["short_id"]}}
    return srv, cli


def reality_inbound_id(con):
    r = con.execute("SELECT id FROM inbounds WHERE tag=?", (REALITY_TAG,)).fetchone()
    return r[0] if r else None


def cdn_inbound_id(con):
    r = con.execute("SELECT id FROM inbounds WHERE tag=?", (CDN_TAG,)).fetchone()
    return r[0] if r else None


def hy2_inbound_id(con):
    r = con.execute("SELECT id FROM inbounds WHERE tag=?", (HY2_TAG,)).fetchone()
    return r[0] if r else None


def hysteria_tls_id(con):
    """返回共享的 Hysteria2 自签名 TLS 对象；不存在时重建，不依赖任何旧入站 ID。"""
    r = con.execute("SELECT id FROM tls WHERE name='company-hy2-selfsigned'").fetchone()
    if r:
        return r[0]
    srv = {"enabled": True, "server_name": "example.com",
           "certificate_path": "/etc/hysteria/server.crt", "key_path": "/etc/hysteria/server.key"}
    cli = {"enabled": True, "server_name": "example.com", "insecure": True}
    cur = con.execute("INSERT INTO tls(name,server,client) VALUES(?,?,?)",
                      ("company-hy2-selfsigned", json.dumps(srv).encode(), json.dumps(cli).encode()))
    return cur.lastrowid


def hy2_sync_users(con):
    """同步共享 Hysteria2 入站的用户密码；不修改其他入站，不设置任何速率。"""
    iid = hy2_inbound_id(con)
    if not iid:
        return
    a = adb()
    names = [r[0] for r in a.execute("SELECT client_name FROM users ORDER BY id")]
    a.close()
    users = []
    for client_name in names:
        row = con.execute("SELECT config FROM clients WHERE name=?", (client_name,)).fetchone()
        if not row:
            continue
        cfgj = json.loads(dec(row[0])).get("hysteria2")
        if cfgj and cfgj.get("password"):
            users.append({"name": cfgj.get("name") or client_name, "password": cfgj["password"]})
    row = con.execute("SELECT options FROM inbounds WHERE id=?", (iid,)).fetchone()
    opt = json.loads(dec(row[0]))
    opt["users"] = users
    opt["ignore_client_bandwidth"] = True
    opt.pop("up_mbps", None)
    opt.pop("down_mbps", None)
    con.execute("UPDATE inbounds SET options=? WHERE id=?", (json.dumps(opt).encode(), iid))


def ensure_hy2():
    """确保全员共享的 UDP 443 入站存在，不依赖任何按用户创建的端口。"""
    con = sui()
    changed = False
    if not hy2_inbound_id(con):
        opt = {"listen": "::", "listen_port": HY2_PORT, "users": [],
               "ignore_client_bandwidth": True}
        out = {"type": "hysteria2", "tag": HY2_TAG, "server": SERVER_IP,
               "server_port": HY2_PORT, "ignore_client_bandwidth": True}
        addrs = [{"remark": NODE_REGION, "server": SERVER_IP, "server_port": HY2_PORT}]
        con.execute("INSERT INTO inbounds(type,tag,enable,tls_id,addrs,out_json,options) VALUES('hysteria2',?,1,?,?,?,?)",
                    (HY2_TAG, hysteria_tls_id(con), json.dumps(addrs).encode(),
                     json.dumps(out).encode(), json.dumps(opt).encode()))
        changed = True
    hy2_sync_users(con)
    con.commit()
    con.close()
    if changed:
        restart_sui()


def reality_sync_users(con):
    """把 s-ui 里 443( Reality ) 和 2053( CDN ) 两个共享入站的用户列表与管理台 users 表对齐。
    新增/删除用户后调用。Reality 需要 flow，WebSocket 不能带 flow。"""
    a = adb()
    users = [(r["client_name"], r["vless_uuid"]) for r in a.execute(
        "SELECT client_name,vless_uuid FROM users WHERE vless_uuid IS NOT NULL")]
    a.close()
    tags = (REALITY_TAG, CDN_TAG) if CDN_ENABLED else (REALITY_TAG,)
    for tag in tags:
        r = con.execute("SELECT id,options FROM inbounds WHERE tag=?", (tag,)).fetchone()
        if not r:
            continue
        iid, opt = r[0], json.loads(dec(r[1]))
        if tag == REALITY_TAG:
            opt["users"] = [{"name": n, "uuid": u, "flow": "xtls-rprx-vision"} for n, u in users]
        else:
            opt["users"] = [{"name": n, "uuid": u} for n, u in users]
        con.execute("UPDATE inbounds SET options=? WHERE id=?", (json.dumps(opt).encode(), iid))


def ensure_cdn():
    """创建 CDN 回源入站（VLESS+WS+TLS:2053，证书复用自签，Cloudflare Full 模式不校验证书），
    并把它加入所有已有客户端的统计范围。只在首次创建时重载核心。未配置 cdn_host 时跳过。"""
    if not CDN_ENABLED:
        return
    con = sui()
    if cdn_inbound_id(con):
        con.close()
        return
    opt = {"listen": "::", "listen_port": CDN_PORT, "users": [],
           "transport": {"type": "ws", "path": CDN_WS_PATH,
                         "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}}
    out = {"type": "vless", "tag": CDN_TAG, "server": CDN_HOST, "server_port": 443,
           "tls": {"enabled": True, "server_name": CDN_HOST},
           "transport": {"type": "ws", "path": CDN_WS_PATH, "headers": {"Host": CDN_HOST}}}
    addrs = [{"remark": "CDN", "server": CDN_HOST, "server_port": 443}]
    con.execute("INSERT INTO inbounds(type,tag,enable,tls_id,addrs,out_json,options) VALUES('vless',?,1,?,?,?,?)",
                (CDN_TAG, hysteria_tls_id(con), json.dumps(addrs).encode(), json.dumps(out).encode(), json.dumps(opt).encode()))
    cid = cdn_inbound_id(con)
    a = adb()
    for r in a.execute("SELECT client_name FROM users").fetchall():
        cl = con.execute("SELECT inbounds FROM clients WHERE name=?", (r["client_name"],)).fetchone()
        if cl:
            inb = json.loads(dec(cl[0]))
            if cid not in inb:
                inb.append(cid)
                con.execute("UPDATE clients SET inbounds=? WHERE name=?",
                            (json.dumps(inb).encode(), r["client_name"]))
    a.close()
    reality_sync_users(con)
    con.commit()
    con.close()
    restart_sui()


def ensure_reality():
    """启动时执行：创建 443 的 VLESS+Reality 入站（若不存在），并给所有老用户补发 uuid。只在有变更时重载核心。"""
    a = adb()
    try:
        a.execute("ALTER TABLE users ADD COLUMN vless_uuid TEXT")
        a.commit()
    except sqlite3.OperationalError:
        pass   # 列已存在
    a.close()
    con = sui()
    changed = False
    srv, cli = reality_tls()
    if not reality_inbound_id(con):
        con.execute("INSERT INTO tls(name,server,client) VALUES(?,?,?)",
                    ("vpn-reality", json.dumps(srv).encode(), json.dumps(cli).encode()))
        tid = con.execute("SELECT id FROM tls WHERE name='vpn-reality'").fetchone()[0]
        opt = {"listen": "::", "listen_port": 443, "users": []}
        out = {"type": "vless", "tag": REALITY_TAG, "server": SERVER_IP, "server_port": 443,
               "flow": "xtls-rprx-vision", "tls": cli}
        addrs = [{"remark": NODE_REGION, "server": SERVER_IP, "server_port": 443}]
        con.execute("INSERT INTO inbounds(type,tag,enable,tls_id,addrs,out_json,options) VALUES('vless',?,1,?,?,?,?)",
                    (REALITY_TAG, tid, json.dumps(addrs).encode(), json.dumps(out).encode(), json.dumps(opt).encode()))
        changed = True
    iid = reality_inbound_id(con)
    a = adb()
    for r in a.execute("SELECT id,client_name FROM users WHERE vless_uuid IS NULL OR vless_uuid=''").fetchall():
        import uuid as _uuid
        uuid = str(_uuid.uuid4())
        a.execute("UPDATE users SET vless_uuid=? WHERE id=?", (uuid, r["id"]))
        # 客户端行：补 vless 凭据，并把 443 入站加入其统计范围
        cl = con.execute("SELECT config,inbounds FROM clients WHERE name=?", (r["client_name"],)).fetchone()
        if cl:
            cfgj = json.loads(dec(cl[0]))
            cfgj["vless"] = {"name": r["client_name"], "uuid": uuid, "flow": "xtls-rprx-vision"}
            inb = json.loads(dec(cl[1]))
            if iid not in inb:
                inb.append(iid)
            con.execute("UPDATE clients SET config=?,inbounds=? WHERE name=?",
                        (json.dumps(cfgj).encode(), json.dumps(inb).encode(), r["client_name"]))
        changed = True
    a.commit()
    a.close()
    reality_sync_users(con)
    con.commit()
    con.close()
    if changed:
        restart_sui()


# ---------------- 初始化 ----------------
def init():
    os.makedirs(BASE, exist_ok=True)
    c = adb()
    c.execute("""CREATE TABLE IF NOT EXISTS admins(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, salt TEXT, hash TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, token TEXT UNIQUE, client_name TEXT,
        inbound_id INTEGER, remark TEXT, created_at INTEGER)""")
    if not c.execute("SELECT 1 FROM admins LIMIT 1").fetchone():
        pw = secrets.token_urlsafe(12)
        salt, h = hash_pw(pw)
        c.execute("INSERT INTO admins(username,salt,hash) VALUES('admin',?,?)", (salt, h))
        with open(CRED_FILE, "w") as f:
            f.write(f"管理员账号: admin\n管理员密码: {pw}\n")
        os.chmod(CRED_FILE, 0o600)
    c.commit()
    c.close()


# ---------------- s-ui 操作 ----------------
def create_user(remark, gb, days):
    con = sui()
    iid = hy2_inbound_id(con)
    if not iid:
        con.close()
        raise RuntimeError("共享 Hysteria2 入站不存在")
    port = HY2_PORT
    alpha = string.ascii_letters + string.digits
    name = "".join(secrets.choice(alpha) for _ in range(21))
    pw = "".join(secrets.choice(alpha + "-_") for _ in range(32))
    now = int(time.time())
    expiry = 0 if days == 0 else now + days * 86400

    cfgj = json.dumps({"hysteria2": {"name": name, "password": pw}}).encode()
    lbl = urllib.parse.quote("高速直连", safe="")
    pin_part = f"&pinSHA256={PIN}" if PIN else ""
    uri = (f"hysteria2://{pw}@{SERVER_IP}:{port}?security=tls&insecure=1"
           f"{pin_part}&sni=example.com&fastopen=0#{lbl}")
    links = json.dumps([{"remark": "高速直连", "type": "local", "uri": uri}]).encode()
    vol = int(gb * 1024 ** 3)
    rid = reality_inbound_id(con)
    uuid = str(__import__("uuid").uuid4())
    if rid:
        cfgj = json.dumps({"hysteria2": {"name": name, "password": pw},
                          "vless": {"name": name, "uuid": uuid, "flow": "xtls-rprx-vision"}}).encode()
    inb_ids = [iid] + [x for x in (rid, cdn_inbound_id(con)) if x]
    con.execute("""INSERT INTO clients(enable,name,config,inbounds,links,volume,expiry,down,up,desc,"group",remark,
        created_at,online_at,delay_start,auto_reset,reset_days,next_reset,total_up,total_down)
        VALUES(1,?,?,?,?,?,?,0,0,'管理台创建','管理台',?,?,0,0,1,30,?,0,0)""",
                (name, cfgj, json.dumps(inb_ids).encode(), links, vol, expiry, remark, now, now + 30 * 86400))
    con.execute("INSERT INTO changes(date_time,actor,key,action,obj) VALUES(?,?,?,?,?)",
                (now, "vpnadmin", "clients", "new", json.dumps({"name": name, "remark": remark}).encode()))

    # 先保存管理台用户，再同步三个共享入站，确保新密码和 UUID 立即生效。
    token = secrets.token_urlsafe(24)
    a = adb()
    a.execute("INSERT INTO users(token,client_name,inbound_id,remark,created_at,vless_uuid) VALUES(?,?,?,?,?,?)",
              (token, name, iid, remark, now, uuid))
    a.commit()
    a.close()
    hy2_sync_users(con)
    reality_sync_users(con)
    con.commit()
    con.close()
    restart_sui()
    return token


def delete_user(token):
    a = adb()
    row = a.execute("SELECT client_name,inbound_id FROM users WHERE token=?", (token,)).fetchone()
    if not row:
        a.close()
        return
    # 先删除管理台用户，再同步共享 Reality/CDN 入站，避免已删除 UUID 残留。
    a.execute("DELETE FROM users WHERE token=?", (token,))
    a.commit()
    a.close()
    con = sui()
    con.execute("DELETE FROM clients WHERE name=?", (row["client_name"],))
    hy2_sync_users(con)
    reality_sync_users(con)
    con.commit()
    con.close()
    restart_sui()


def update_user(token, remark, gb, days):
    """只修改备注、流量配额和有效天数；共享端口与不限速策略不变。"""
    a = adb()
    row = a.execute("SELECT client_name FROM users WHERE token=?", (token,)).fetchone()
    if not row:
        a.close()
        return False
    cn = row["client_name"]
    now = int(time.time())
    expiry = 0 if days == 0 else now + days * 86400
    vol = int(gb * 1024 ** 3)
    con = sui()
    con.execute("UPDATE clients SET volume=?,expiry=?,remark=? WHERE name=?",
                (vol, expiry, remark, cn))
    con.commit()
    con.close()
    a.execute("UPDATE users SET remark=? WHERE token=?", (remark, token))
    a.commit()
    a.close()
    restart_sui()
    return True


def purge_expired():
    """删除所有已到期的用户（有效天数到期）。批量处理，只重启一次核心。返回删除数量。"""
    a = adb()
    rows = a.execute("SELECT token,client_name,inbound_id FROM users").fetchall()
    con = sui()
    now = int(time.time())
    expired = []
    for r in rows:
        cl = con.execute("SELECT expiry FROM clients WHERE name=?", (r["client_name"],)).fetchone()
        if cl and cl[0] and cl[0] < now:
            expired.append(r)
    if not expired:
        con.close()
        a.close()
        return 0
    for r in expired:
        con.execute("DELETE FROM clients WHERE name=?", (r["client_name"],))
        a.execute("DELETE FROM users WHERE token=?", (r["token"],))
    a.commit()   # 先提交管理台库，共享入站同步才能看到删除后的用户列表
    hy2_sync_users(con)
    reality_sync_users(con)
    con.commit()
    con.close()
    a.close()
    restart_sui()
    return len(expired)


def _expiry_watcher():
    """后台守护：每分钟检查一次，自动删除到期用户。"""
    while True:
        time.sleep(60)
        try:
            n = purge_expired()
            if n:
                print(f"[expiry] 自动删除 {n} 个到期用户", flush=True)
        except Exception as e:
            print("[expiry] 清理出错:", e, flush=True)


def list_users():
    a = adb()
    rows = a.execute("SELECT * FROM users ORDER BY id").fetchall()
    a.close()
    con = sui()
    result = []
    for r in rows:
        cl = con.execute("SELECT volume,up,down,expiry,enable FROM clients WHERE name=?",
                         (r["client_name"],)).fetchone()
        vol, u, d, expiry, enable = cl if cl else (0, 0, 0, 0, 0)
        result.append({
            "token": r["token"], "remark": r["remark"],
            "volume": vol, "used": (u or 0) + (d or 0),
            "expiry": expiry, "enable": enable,
        })
    con.close()
    return result


def get_by_token(token):
    a = adb()
    r = a.execute("SELECT * FROM users WHERE token=?", (token,)).fetchone()
    a.close()
    if not r:
        return None
    con = sui()
    cl = con.execute("SELECT config,volume,up,down,expiry FROM clients WHERE name=?",
                     (r["client_name"],)).fetchone()
    ib = con.execute("SELECT options FROM inbounds WHERE id=?", (r["inbound_id"],)).fetchone()
    con.close()
    if not cl or not ib:
        return None
    pw = json.loads(dec(cl[0]))["hysteria2"]["password"]
    o = json.loads(dec(ib[0]))
    return {"remark": r["remark"], "password": pw, "port": HY2_PORT,
            "vless_uuid": r["vless_uuid"],
            "volume": cl[1], "upload": cl[2], "download": cl[3], "expiry": cl[4]}


# ---------------- Clash YAML ----------------
# 平台分组：组名 -> (显示图标名, 规则集名)
PLATFORM_GROUPS = [
    ("YouTube", "📺 YouTube", "YouTube"),
    ("Telegram", "✈️ Telegram", "Telegram"),
    ("GitHub", "🐙 GitHub", "GitHub"),
    ("X", "🐦 X", "Twitter"),
    ("Netflix", "🎬 Netflix", "Netflix"),
    ("OpenAI", "🤖 OpenAI", "OpenAI"),
    ("Google", "🌐 Google", "Google"),
]
RULE_URL = "https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Clash/{n}/{n}.yaml"


def clash_yaml(u):
    # 节点名不携带用户名；同一组名称可安全用于每个独立订阅。
    name = json.dumps("高速直连", ensure_ascii=False)
    name_tcp = json.dumps("稳定直连", ensure_ascii=False)
    name_cdn = json.dumps("备用线路", ensure_ascii=False)
    # 默认只显示“自动选择 / 高速直连 / 备用线路”。稳定直连作为自动组首选，不额外占主界面。
    # 自动组使用 fallback：当前 TCP 可用时持续使用，只有失败才切 CDN，避免 url-test 来回跳节点。
    manual_nodes = [name]
    auto_nodes = [name]
    proxies = (f'  - name: {name}\n    type: hysteria2\n    server: {SERVER_IP}\n    port: {u["port"]}\n'
               f'    password: {u["password"]}\n    sni: example.com\n    skip-cert-verify: true\n    alpn: [h3]\n')
    if u.get("vless_uuid"):
        _, cli = reality_tls()
        proxies += (f'  - name: {name_tcp}\n    type: vless\n    server: {SERVER_IP}\n    port: 443\n'
                    f'    uuid: {u["vless_uuid"]}\n    flow: xtls-rprx-vision\n    tls: true\n'
                    f'    servername: {REALITY_SNI}\n    client-fingerprint: chrome\n'
                    f'    reality-opts:\n      public-key: {cli["reality"]["public_key"]}\n'
                    f'      short-id: {cli["reality"]["short_id"]}\n')
        if CDN_ENABLED:
            # 只保留一个 CDN 域名备用节点，不生成优选 IP 变体，避免客户端来回跳。
            proxies += (f'  - name: {name_cdn}\n    type: vless\n    server: {CDN_HOST}\n    port: 443\n'
                        f'    uuid: {u["vless_uuid"]}\n    tls: true\n    servername: {CDN_HOST}\n'
                        f'    client-fingerprint: chrome\n    network: ws\n'
                        f'    ws-opts:\n      path: {CDN_WS_PATH}\n      headers:\n        Host: {CDN_HOST}\n')
            manual_nodes.append(name_cdn)
            auto_nodes = [name_tcp, name_cdn]
        else:
            auto_nodes = [name_tcp]
    # rule-providers
    providers = ""
    for key, disp, rule in PLATFORM_GROUPS:
        providers += (f'  {key}: {{type: http, behavior: classical, '
                      f'url: "{RULE_URL.format(n=rule)}", path: ./ruleset/{key}.yaml, interval: 86400}}\n')
    # rules：平台规则全部指向「节点选择」，国内直连，其余走代理
    rules = ""
    for key, disp, rule in PLATFORM_GROUPS:
        rules += f'  - RULE-SET,{key},🚀 节点选择\n'
    rules += ('  - GEOSITE,cn,DIRECT\n'
              '  - GEOIP,CN,DIRECT\n'
              '  - MATCH,🚀 节点选择\n')
    return f"""# FlClash 订阅配置（flclash-vpn-admin 生成）
# 稳定直连优先 · 故障才切备用线路 · 高速直连手动选择 · 规则每日更新
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
unified-delay: true
external-controller: 127.0.0.1:9090
tcp-concurrent: true

dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: ["+.lan", "+.local", "+.market.xiaomi.com", "localhost.ptlogin2.qq.com"]
  default-nameserver: [223.5.5.5, 119.29.29.29]
  nameserver: ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"]
  fallback: ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"]
  fallback-filter:
    geoip: true
    geoip-code: CN
    geosite: [gfw]
    ipcidr: [240.0.0.0/4]

proxies:
{proxies}
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies: ["♻️ 自动选择", {", ".join(manual_nodes)}, "DIRECT"]
  - name: "♻️ 自动选择"
    type: fallback
    url: http://www.gstatic.com/generate_204
    interval: 120
    proxies: [{", ".join(auto_nodes)}]

rule-providers:
{providers}
rules:
{rules}
tun:
  enable: true
  stack: mixed
  auto-route: true
  auto-detect-interface: true
  dns-hijack: [any:53]
"""


# ---------------- 页面 ----------------
CSS = """
:root{--bg:#f4f7fb;--panel:#ffffff;--panel2:#f8fafc;--border:#d8e0ec;--border2:#e6ebf2;
--text:#172033;--muted:#64748b;--primary:#2563eb;--primary2:#1d4ed8;
--green:#16a34a;--red:#dc2626;--amber:#d97706;--topbar:rgba(255,255,255,.88);
--bar:#e2e8f0;--avatar1:#e2e8f0;--avatar2:#f1f5f9;--rowhover:rgba(15,23,42,.025);color-scheme:light}
html[data-theme="dark"]{--bg:#0b0f17;--panel:#131a26;--panel2:#0f1520;--border:#22304a;--border2:#1b2434;
--text:#e6ebf3;--muted:#8a97ad;--primary:#3b82f6;--primary2:#2563eb;
--green:#22c55e;--red:#ef4444;--amber:#f59e0b;--topbar:rgba(11,15,23,.85);
--bar:#1e293b;--avatar1:#334155;--avatar2:#1e293b;--rowhover:rgba(255,255,255,.02);color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif}
a{color:var(--primary);text-decoration:none}
.wrap{max-width:1140px;margin:0 auto;padding:0 20px 40px}
.topbar{position:sticky;top:0;z-index:20;background:var(--topbar);backdrop-filter:blur(10px);border-bottom:1px solid var(--border2);margin-bottom:24px}
.topbar .in{max-width:1140px;margin:0 auto;padding:14px 20px;display:flex;align-items:center;justify-content:space-between;gap:12px}
.brand{display:flex;align-items:center;gap:10px;font-size:17px;font-weight:700}
.brand .logo{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,var(--primary),#7c3aed);display:flex;align-items:center;justify-content:center;font-size:18px}
.brand small{display:block;font-size:11px;color:var(--muted);font-weight:400}
.topright{display:flex;align-items:center;gap:10px;color:var(--muted);font-size:13px}
.avatar{width:28px;height:28px;border-radius:50%;background:var(--panel);border:1px solid var(--border);display:inline-flex;align-items:center;justify-content:center;font-size:12px;color:var(--text)}
.btn{display:inline-flex;align-items:center;gap:6px;background:var(--primary);color:#fff;border:none;border-radius:8px;padding:9px 16px;font-size:13px;font-weight:600;cursor:pointer;transition:.15s}
.btn:hover{background:var(--primary2)}
.btn.ghost{background:transparent;border:1px solid var(--border);color:var(--text)}
.btn.ghost:hover{border-color:var(--primary);color:var(--primary)}
.btn.sm{padding:6px 12px;font-size:12px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:22px}
.stat{background:var(--panel);border:1px solid var(--border2);border-radius:12px;padding:16px 18px}
.stat .ic{width:34px;height:34px;border-radius:9px;display:flex;align-items:center;justify-content:center;font-size:17px;margin-bottom:10px}
.stat .num{font-size:22px;font-weight:700;line-height:1.15}
.stat .lb{color:var(--muted);font-size:12px;margin-top:3px}
.card{background:var(--panel);border:1px solid var(--border2);border-radius:12px;margin-bottom:20px;overflow:hidden}
.card-h{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:16px 20px;border-bottom:1px solid var(--border2);flex-wrap:wrap}
.card-h h2{margin:0;font-size:15px}
.card-h .sub{color:var(--muted);font-size:12px;margin-top:2px}
.card-b{padding:6px 20px 18px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--muted);font-weight:600;font-size:12px;text-align:left;padding:12px 10px;border-bottom:1px solid var(--border2);white-space:nowrap}
td{padding:14px 10px;border-bottom:1px solid var(--border2);vertical-align:middle}
tbody tr:last-child td{border-bottom:none}
tbody tr:hover{background:var(--rowhover)}
.ucell{display:flex;align-items:center;gap:10px}
.uavatar{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,var(--avatar1),var(--avatar2));border:1px solid var(--border);display:flex;align-items:center;justify-content:center;font-weight:700;font-size:14px;flex-shrink:0}
.uname{font-weight:600}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:5px;vertical-align:middle}
.dot.on{background:var(--green)}
.dot.off{background:var(--muted)}
.badge{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:600;margin-top:3px}
.badge.green{background:rgba(34,197,94,.14);color:var(--green)}
.badge.gray{background:rgba(138,151,173,.14);color:var(--muted)}
.badge.amber{background:rgba(245,158,11,.14);color:var(--amber)}
.badge.red{background:rgba(239,68,68,.14);color:var(--red)}
.bar{display:block;background:var(--bar);height:6px;border-radius:4px;overflow:hidden;margin:6px 0 4px;min-width:100px}
.bar>i{display:block;height:6px;border-radius:4px;background:var(--primary)}
.bar>i.warn{background:var(--amber)}
.bar>i.full{background:var(--red)}
.muted{color:var(--muted);font-size:12px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.sub{font-family:ui-monospace,Menlo,monospace;font-size:11px;color:var(--primary);word-break:break-all;line-height:1.5}
.acts{display:flex;gap:6px;flex-wrap:wrap}
.iconbtn{background:var(--panel2);border:1px solid var(--border);color:var(--text);border-radius:7px;padding:6px 10px;font-size:12px;cursor:pointer;transition:.15s;display:inline-block}
.iconbtn:hover{border-color:var(--primary);color:var(--primary)}
.iconbtn.danger:hover{border-color:var(--red);color:var(--red)}
label{display:block;font-size:12px;color:var(--muted);margin:0 0 6px}
input,select{width:100%;background:var(--panel2);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:10px 12px;font-size:14px;font-family:inherit}
input:focus{outline:none;border-color:var(--primary)}
.row{display:grid;grid-template-columns:repeat(2,1fr);gap:16px}
.field{margin-bottom:16px}
.hint{font-size:11px;color:var(--muted);margin-top:5px}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.6);backdrop-filter:blur(3px);display:none;align-items:center;justify-content:center;z-index:50;padding:20px}
.modal.show{display:flex}
.modal-box{background:var(--panel);border:1px solid var(--border);border-radius:14px;width:100%;max-width:460px;max-height:90vh;overflow:auto;box-shadow:0 20px 60px rgba(0,0,0,.5)}
.modal-h{display:flex;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid var(--border2)}
.modal-h h3{margin:0;font-size:15px}
.modal-b{padding:20px}
.x{background:none;border:none;color:var(--muted);font-size:22px;cursor:pointer;line-height:1}
.qrimg{display:block;margin:0 auto;background:#fff;padding:12px;border-radius:12px;width:220px;height:220px}
.toast{position:fixed;left:50%;bottom:28px;transform:translateX(-50%);background:var(--panel);border:1px solid var(--primary);color:var(--text);padding:12px 20px;border-radius:10px;font-size:13px;z-index:60;box-shadow:0 10px 30px rgba(0,0,0,.4);display:none;max-width:90vw}
.toast.show{display:block}
.empty{text-align:center;color:var(--muted);padding:40px 0}
.warn{background:rgba(245,158,11,.08);border:1px solid rgba(245,158,11,.25);border-radius:8px;padding:10px 14px;font-size:12px;color:var(--amber)}
.dlgrid{display:grid;grid-template-columns:repeat(5,1fr);gap:8px}
.dlbtn{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;background:var(--panel2);border:1px solid var(--border);border-radius:9px;padding:12px 4px;color:var(--text);transition:.15s;text-align:center}
.dlbtn:hover{border-color:var(--primary);color:var(--primary)}
.dlbtn .ic{font-size:20px}
.dlbtn .t{font-size:11px;font-weight:600;color:var(--text);white-space:nowrap}
.foot{margin-top:18px;text-align:center;font-size:11px;color:var(--muted);opacity:.7}
.m-only{display:none}
.ucard{background:var(--panel2);border:1px solid var(--border2);border-radius:10px;margin:12px 0;overflow:hidden}
.ucard summary{display:flex;align-items:center;gap:12px;padding:14px;cursor:pointer;list-style:none;-webkit-tap-highlight-color:transparent}
.ucard summary::-webkit-details-marker{display:none}
.ucard .usum{flex:1;min-width:0}
.ucard .chev{color:var(--muted);transition:transform .2s;font-size:18px;flex-shrink:0}
.ucard[open] .chev{transform:rotate(90deg)}
.ucard .udetail{padding:4px 14px 14px;border-top:1px solid var(--border2)}
.ucard .drow{padding:8px 0}
.ucard .drow .lb{color:var(--muted);font-size:11px;margin-bottom:4px}
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.login-card{width:100%;max-width:460px;background:var(--panel);border:1px solid var(--border2);border-radius:16px;padding:32px}
.theme-btn{white-space:nowrap}
.login-theme{position:fixed;top:18px;right:20px;z-index:35;background:var(--panel)}
@media(max-width:768px){
  .pc-only{display:none}
  .m-only{display:block}
  /* 手机端整体收紧：外边距更小，一屏能看到更多内容 */
  .wrap{padding:0 12px 30px}
  .topbar{margin-bottom:14px}
  .topbar .in{padding:10px 12px}
  .topright{gap:6px}
  .topright .avatar,.topright .username{display:none}
  .theme-btn .theme-text{display:none}
  .theme-btn{padding:7px 9px}
  .login-theme{top:12px;right:12px}
  .card-h{padding:14px;flex-direction:column;align-items:flex-start}
  .card-b{padding:12px}
  /* 统计卡压缩：四张卡从占近两屏缩到一屏内 */
  .stats{grid-template-columns:repeat(2,1fr);gap:10px;margin-bottom:14px}
  .stat{padding:12px 14px;border-radius:10px}
  .stat .ic{width:26px;height:26px;border-radius:7px;font-size:13px;margin-bottom:6px}
  .stat .num{font-size:19px}
  .stat .lb{font-size:11px;margin-top:2px}
  /* 手机上下载区改两列，最后一个（Linux）独占一行，避免落单 */
  .dlgrid{grid-template-columns:repeat(2,1fr)}
  .dlbtn:last-child{grid-column:1/-1}
  /* 弹窗内的速率/流量/天数保持两列（数值都很短），避免弹窗被拉得过长 */
  .row{grid-template-columns:1fr 1fr;gap:10px}
  .field{margin-bottom:12px}
  /* 操作按钮加大点击区域；五个按钮在 375px 宽的真机上也能排满一行 */
  .iconbtn{padding:9px 10px;font-size:12px}
  .acts{gap:6px}
  .acts form{display:contents}
  table,thead,tbody,tr,td{display:block;width:100%}
  thead{display:none}
  tbody tr{border:1px solid var(--border2);border-radius:10px;padding:8px 14px;margin:12px 0;background:var(--panel2)}
  td{border:none;padding:8px 0}
  td::before{content:attr(data-label);display:block;color:var(--muted);font-size:11px;margin-bottom:4px}
  td.nolabel::before{content:none}
  td>span{display:block;width:100%;max-width:100%;overflow-wrap:anywhere}
  .bar{width:100%;max-width:100%;min-width:0}
}
"""

# 在 CSS 加载前恢复主题，避免页面先闪一下别的颜色；默认白天模式。
THEME_INIT = """try{document.documentElement.dataset.theme=localStorage.getItem('vpn-theme')||'light'}catch(e){document.documentElement.dataset.theme='light'}"""


def login_page(err=""):
    icons = {"Windows": "🪟", "macOS": "", "Android": "🤖", "Linux": "🐧"}
    dls = ""
    for fn, plat, desc in CLIENTS:
        # 卡片只放图标 + 平台名（紧凑，PC 可一行排满 5 个），具体架构放 title 提示
        dls += (f'<a class=dlbtn href=/dl/{fn} title="{desc}"><span class=ic>{icons[plat]}</span>'
                f'<span class=t>{plat}</span></a>')
    return f"""<html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>登录 · VPN 管理控制台</title><script>{THEME_INIT}</script><style>{CSS}</style></head><body>
    <button type=button class="btn ghost sm theme-btn login-theme" data-theme-toggle onclick=toggleTheme() title="切换白天/黑夜模式"><span class=theme-icon>🌙</span><span class=theme-text>黑夜</span></button>
    <div class=login-wrap><div class=login-card>
      <div class=brand style=margin-bottom:6px><span class=logo>🛡️</span><span>VPN 管理控制台<small>FlClash 订阅与流量管理</small></span></div>
      <p class=muted style="margin:14px 0 22px">请使用管理员账号登录</p>
      {'<div class=warn style="margin-bottom:16px;border-color:rgba(239,68,68,.3);color:#ef4444;background:rgba(239,68,68,.08)">' + err + '</div>' if err else ''}
      <form method=post action=/login>
        <div class=field><label>账号</label><input name=username autofocus autocapitalize=off autocomplete=username></div>
        <div class=field><label>密码</label><input name=password type=password autocomplete=current-password></div>
        <button class=btn style=width:100%;justify-content:center;padding:12px;margin-top:6px>登 录</button>
      </form>
      <div style="margin-top:24px;border-top:1px solid var(--border2);padding-top:18px">
        <div class=muted style="text-align:center;margin-bottom:12px">还没有客户端？下载 FlClash v0.8.93（无需登录）</div>
        <div class=dlgrid>{dls}</div>
        <div class=hint style="text-align:center;margin-top:10px">下载人数较多时将自动跳转官方源，不影响速度</div>
      </div>
      <div class=foot>VPN 管理控制台 · 仅限授权成员使用</div>
    </div></div><script>{JS}</script></body></html>"""


def fmt_gb(b):
    """按量级智能取舍小数位：≥100 GB 不带小数，≥10 GB 一位，其余两位，避免 100.00 GB 这种冗余"""
    g = b / 1024 ** 3
    if g >= 100:
        return f"{g:.0f} GB"
    if g >= 10:
        return f"{g:.1f} GB"
    return f"{g:.2f} GB"


def short_sub(sub):
    """订阅链接缩略显示：保留域名 + token 前后各 4 位，完整链接通过「复制链接」获取"""
    head, token = sub.rsplit("/", 1)
    return f"{head}/{token[:4]}…{token[-4:]}" if len(token) > 10 else sub


JS = r"""
function applyTheme(t){
  t=t==='dark'?'dark':'light';
  document.documentElement.dataset.theme=t;
  try{localStorage.setItem('vpn-theme',t);}catch(e){}
  document.querySelectorAll('[data-theme-toggle]').forEach(function(b){
    var dark=t==='dark';
    var icon=b.querySelector('.theme-icon'),text=b.querySelector('.theme-text');
    if(icon)icon.textContent=dark?'☀️':'🌙';
    if(text)text.textContent=dark?'白天':'黑夜';
    b.setAttribute('aria-label',dark?'切换到白天模式':'切换到黑夜模式');
  });
}
function toggleTheme(){applyTheme(document.documentElement.dataset.theme==='dark'?'light':'dark');}
function openModal(id){document.getElementById(id).classList.add('show');}
function closeModal(id){document.getElementById(id).classList.remove('show');}
function showQr(src,name){
  document.getElementById('qrImg').src=src;
  document.getElementById('qrTitle').textContent=name+' · 扫码导入';
  openModal('qrModal');
}
function editUser(token,remark,gb,days){
  document.getElementById('editForm').action='/edit/'+token;
  document.getElementById('e_remark').value=remark;
  document.getElementById('e_gb').value=gb;
  document.getElementById('e_days').value=days;
  openModal('editModal');
}
function copySub(t,btn){
  var done=function(){var o=btn.dataset.orig||btn.textContent;btn.dataset.orig=o;btn.textContent='已复制 ✓';setTimeout(function(){btn.textContent=o;},1500);};
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(t).then(done).catch(function(){prompt('手动复制：',t);});
  }else{prompt('手动复制：',t);}
}
function showToast(t){
  var el=document.getElementById('toast');if(!el)return;
  el.textContent=t;el.classList.add('show');
  setTimeout(function(){el.classList.remove('show');},4500);
}
document.addEventListener('DOMContentLoaded',function(){
  applyTheme(document.documentElement.dataset.theme||'light');
  document.querySelectorAll('.modal').forEach(function(m){
    m.addEventListener('click',function(e){if(e.target===m)m.classList.remove('show');});
  });
  if(window.__MSG){showToast(window.__MSG);}
});
"""


def dashboard(user, users, msg=""):
    total = len(users)
    online = sum(1 for u in users if u["enable"])
    total_vol = sum(u["volume"] for u in users)
    total_used = sum(u["used"] for u in users)
    now = int(time.time())
    rows = ""
    cards = ""
    for u in users:
        sub = f"{PUBLIC_BASE}/s/{u['token']}"
        remain = max(u["volume"] - u["used"], 0)
        pct = min(u["used"] / u["volume"] * 100, 100) if u["volume"] else 0
        barcls = "full" if pct >= 100 else ("warn" if pct >= 80 else "")
        if not u["expiry"]:
            exp_html, exp_short = '<span class="badge gray">永久</span>', "永久"
        else:
            dleft = (u["expiry"] - now) // 86400
            dstr = datetime.fromtimestamp(u["expiry"]).strftime("%Y-%m-%d")
            if dleft > MAX_DAYS:
                # 天数超过上限（如历史数据 99999 天）一律按「永久」展示，不再显示离谱数字
                exp_html, exp_short = '<span class="badge gray">永久</span>', "永久"
            elif dleft < 0:
                exp_html, exp_short = f'{dstr}<br><span class="badge red">已到期</span>', "已到期"
            elif dleft <= 7:
                exp_html, exp_short = f'{dstr}<br><span class="badge amber">剩 {dleft} 天</span>', f"剩{dleft}天"
            else:
                exp_html, exp_short = f'{dstr}<br><span class="badge green">剩 {dleft} 天</span>', f"剩{dleft}天"
        status = '<span class="dot on"></span>启用' if u["enable"] else '<span class="dot off"></span>停用'
        dot = '<span class="dot on"></span>' if u["enable"] else '<span class="dot off"></span>'
        initial = (u["remark"][:1] or "?").upper()
        bar = f'<span class=bar><i class="{barcls}" style=width:{pct:.0f}%></i></span>'
        sub_btns = (f'<button type=button class=iconbtn onclick="copySub(\'{sub}\',this)">复制链接</button>'
                    f'<button type=button class=iconbtn onclick="showQr(\'/s/{u["token"]}/qr\',\'{u["remark"]}\')">二维码</button>'
                    f'<a class=iconbtn href=/s/{u["token"]}/yaml>下载</a>')
        acts = f'<div class=acts style=margin-top:8px>{sub_btns}</div>'
        gb_val = round(u["volume"] / 1024 ** 3, 2)
        days_left = 0 if not u["expiry"] else max(0, int((u["expiry"] - now + 86399) // 86400))
        if days_left > MAX_DAYS:   # 超长有效期回填为 0（永久），避免编辑框里出现 99999
            days_left = 0
        sub_short = short_sub(sub)
        editbtn = (f'<button type=button class=iconbtn onclick=\'editUser({json.dumps(u["token"])},'
                   f'{json.dumps(u["remark"], ensure_ascii=False)},{gb_val},{days_left})\'>编辑</button>')
        delform = (f'<form method=post action=/delete/{u["token"]} onsubmit="return confirm(\'确认删除 {u["remark"]}？其配置将立即失效。\')">'
                   f'<button class="iconbtn danger">删除</button></form>')
        # PC 表格行
        rows += f"""<tr>
        <td><span class=ucell><span class=uavatar>{initial}</span><span><span class=uname>{u['remark']}</span><br><span class=muted>{status}</span></span></span></td>
        <td>{fmt_gb(u['used'])} / {fmt_gb(u['volume'])}{bar}<span class=muted>剩 {fmt_gb(remain)} · {pct:.0f}%</span></td>
        <td>{exp_html}</td>
        <td><div class=sub>{sub_short}</div>{acts}</td>
        <td><div class=acts>{editbtn}{delform}</div></td></tr>"""
        # 手机折叠卡：摘要常显，点击展开详情
        cards += f"""<details class=ucard>
        <summary><span class=uavatar>{initial}</span>
          <span class=usum><span class=uname>{u['remark']} {dot}</span>{bar}
          <span class=muted>{fmt_gb(u['used'])}/{fmt_gb(u['volume'])} · {exp_short}</span></span>
          <span class=chev>›</span></summary>
        <div class=udetail>
          <div class=drow><div class=lb>流量使用</div>{fmt_gb(u['used'])} / {fmt_gb(u['volume'])}{bar}<span class=muted>剩 {fmt_gb(remain)} · {pct:.0f}%</span></div>
          <div class=drow><div class=lb>到期时间</div>{exp_html}</div>
          <div class=drow><div class=lb>FlClash 订阅</div><div class=sub>{sub_short}</div></div>
          <div class=acts style="margin-top:10px">{sub_btns}{editbtn}{delform}</div>
        </div></details>"""
    if not rows:
        rows = "<tr><td class=empty>暂无用户，点击右上角「新建用户」开始创建</td></tr>"
        cards = "<div class=empty>暂无用户，点右上角「新建用户」创建</div>"
    return f"""<html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>VPN 管理控制台</title><script>{THEME_INIT}</script><style>{CSS}</style></head><body>
    <div class=topbar><div class=in>
      <div class=brand><span class=logo>🛡️</span><span>VPN 管理控制台<small>FlClash 订阅与流量管理</small></span></div>
      <div class=topright><button type=button class="btn ghost sm theme-btn" data-theme-toggle onclick=toggleTheme() title="切换白天/黑夜模式"><span class=theme-icon>🌙</span><span class=theme-text>黑夜</span></button><span class=avatar>{user[:1].upper()}</span><span class=username>{user}</span><a class="btn ghost sm" href=/logout>退出</a></div>
    </div></div>
    <div class=wrap>
    <div class=stats>
      <div class=stat><div class=ic style=background:rgba(59,130,246,.15)>👥</div><div class=num>{total}</div><div class=lb>总用户数</div></div>
      <div class=stat><div class=ic style=background:rgba(34,197,94,.15)>🟢</div><div class=num>{online}</div><div class=lb>启用中</div></div>
      <div class=stat><div class=ic style=background:rgba(124,58,237,.15)>📊</div><div class=num>{fmt_gb(total_vol)}</div><div class=lb>流量总配额</div></div>
      <div class=stat><div class=ic style=background:rgba(245,158,11,.15)>📈</div><div class=num>{fmt_gb(total_used)}</div><div class=lb>本期已用流量</div></div>
    </div>
    <div class=card>
      <div class=card-h><div><h2>用户管理</h2><div class=sub>全员共享 UDP 443 · 不限速 · 独立流量和有效期，到期自动清理</div></div>
        <button class=btn onclick=openModal('createModal')>＋ 新建用户</button></div>
      <div class=card-b>
        <div class=pc-only><table><thead><tr><th>用户</th><th>流量使用</th><th>到期时间</th><th>订阅</th><th></th></tr></thead>
        <tbody>{rows}</tbody></table></div>
        <div class=m-only>{cards}</div>
      </div>
    </div>
    </div>

    <div class=modal id=createModal><div class=modal-box>
      <div class=modal-h><h3>新建用户</h3><button class=x onclick=closeModal('createModal')>×</button></div>
      <div class=modal-b><form method=post action=/create>
        <div class=field><label>备注名</label><input name=remark required placeholder="如：张三"></div>
        <div class=row>
          <div class=field><label>流量配额 (GB)</label><input name=gb type=number value=100 min=1 max={MAX_GB} step=any required></div>
          <div class=field><label>有效天数</label><input name=days type=number value=0 min=0 max={MAX_DAYS}><div class=hint>0 为永久，最长 {MAX_DAYS} 天；到期自动删除配置</div></div>
        </div>
        <div class=warn>创建后约 2 秒内生效，在线用户会瞬断一下。</div>
        <div style=margin-top:18px;display:flex;gap:10px;justify-content:flex-end>
          <button type=button class="btn ghost" onclick=closeModal('createModal')>取消</button>
          <button class=btn>创建并生成订阅</button>
        </div>
      </form></div>
    </div></div>

    <div class=modal id=editModal><div class=modal-box>
      <div class=modal-h><h3>编辑用户</h3><button class=x onclick=closeModal('editModal')>×</button></div>
      <div class=modal-b><form method=post id=editForm>
        <div class=field><label>备注名</label><input id=e_remark name=remark required></div>
        <div class=row>
          <div class=field><label>流量配额 (GB)</label><input id=e_gb name=gb type=number min=1 max={MAX_GB} step=any required></div>
          <div class=field><label>有效天数</label><input id=e_days name=days type=number min=0 max={MAX_DAYS}><div class=hint>0 为永久；非 0 则从今天起重算到期</div></div>
        </div>
        <div class=warn>保存后约 2 秒内生效。订阅链接不变，客户端无需重新导入。</div>
        <div style=margin-top:18px;display:flex;gap:10px;justify-content:flex-end>
          <button type=button class="btn ghost" onclick=closeModal('editModal')>取消</button>
          <button class=btn>保存修改</button>
        </div>
      </form></div>
    </div></div>

    <div class=modal id=qrModal><div class=modal-box style=max-width:320px>
      <div class=modal-h><h3 id=qrTitle>扫码导入</h3><button class=x onclick=closeModal('qrModal')>×</button></div>
      <div class=modal-b><img id=qrImg class=qrimg src="" alt="二维码"><div class=muted style=text-align:center;margin-top:12px>用 FlClash 扫码添加订阅</div></div>
    </div></div>

    <div class=toast id=toast></div>
    <script>window.__MSG={json.dumps(msg, ensure_ascii=False)};</script>
    <script>{JS}</script>
    </body></html>"""


# ---------------- 应用 ----------------
app = FastAPI(docs_url=None, redoc_url=None)
init()
ensure_hy2()       # 全员共享 Hysteria2 UDP 443，只限制流量和有效期
ensure_reality()   # 确保 443 的 VLESS+Reality 入站存在，老用户自动补发 uuid
ensure_cdn()       # 配置了 cdn_host 时才创建 2053 的 CDN 回源入站
threading.Thread(target=_expiry_watcher, daemon=True).start()


# ---------------- 登录防爆破 ----------------
# 规则：同一 IP 连续失败 LOGIN_MAX_FAIL 次后锁定 LOGIN_LOCK_SEC 秒，期间即使密码正确也拒绝
LOGIN_MAX_FAIL = 5
LOGIN_LOCK_SEC = 600
_login_fails = {}   # {ip: [失败次数, 锁定截止时间戳]}
_login_lock = threading.Lock()


def login_blocked(ip):
    """返回该 IP 当前是否处于锁定状态（并顺带清理过期记录）"""
    with _login_lock:
        rec = _login_fails.get(ip)
        if rec and rec[1] > time.time():
            return int(rec[1] - time.time())
    return 0


def login_failed(ip):
    with _login_lock:
        rec = _login_fails.setdefault(ip, [0, 0])
        # 仅当「曾被锁定且锁定已过期」时才清零重计；初始 rec[1]=0 不能触发清零，否则次数永远累计不起来
        if rec[1] and rec[1] <= time.time():
            rec[0] = 0
        rec[0] += 1
        if rec[0] >= LOGIN_MAX_FAIL:
            rec[1] = time.time() + LOGIN_LOCK_SEC
            rec[0] = 0


def login_ok(ip):
    with _login_lock:
        _login_fails.pop(ip, None)


@app.middleware("http")
async def security_headers(req: Request, call_next):
    """给所有响应加安全头：禁止 iframe 嵌套、禁止 MIME 嗅探、强制 HTTPS、限制引用来源"""
    resp = await call_next(req)
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    if req.url.scheme == "https":
        resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return resp


def current(req: Request):
    return check_session(req.cookies.get("session", ""))


@app.get("/login", response_class=HTMLResponse)
def login_get():
    return login_page()


@app.post("/login")
def login_post(req: Request, username: str = Form(...), password: str = Form(...)):
    # 经 Cloudflare 访问时，真实客户端 IP 在 CF-Connecting-IP 头里；直连 IP:8443 时回退到 client.host
    ip = req.headers.get("cf-connecting-ip") or (req.client.host if req.client else "?")
    left = login_blocked(ip)
    if left:
        return HTMLResponse(login_page(f"登录尝试过多，已暂时锁定，请 {max(1, left // 60)} 分钟后再试"), status_code=429)
    c = adb()
    r = c.execute("SELECT salt,hash FROM admins WHERE username=?", (username,)).fetchone()
    c.close()
    if not r:
        login_failed(ip)
        return HTMLResponse(login_page("账号或密码错误"), status_code=401)
    _, h = hash_pw(password, r["salt"])
    if not hmac.compare_digest(h, r["hash"]):
        login_failed(ip)
        return HTMLResponse(login_page("账号或密码错误"), status_code=401)
    login_ok(ip)
    resp = RedirectResponse("/", status_code=302)
    resp.set_cookie("session", make_session(username), httponly=True,
                    secure=True, samesite="lax", max_age=SESSION_HOURS * 3600)
    return resp


@app.get("/logout")
def logout():
    r = RedirectResponse("/login", status_code=302)
    r.delete_cookie("session")
    return r


@app.get("/", response_class=HTMLResponse)
def home(req: Request, msg: str = ""):
    u = current(req)
    if not u:
        return RedirectResponse("/login", status_code=302)
    return dashboard(u, list_users(), msg)


@app.post("/create")
def create(req: Request, remark: str = Form(...), gb: float = Form(...), days: int = Form(0)):
    if not current(req):
        return RedirectResponse("/login", status_code=302)
    token = create_user(remark.strip(), min(gb, MAX_GB), min(days, MAX_DAYS))
    return RedirectResponse(f"/?msg=" + urllib.parse.quote(f"已创建「{remark}」，订阅 {PUBLIC_BASE}/s/{token}"), status_code=302)


@app.post("/delete/{token}")
def delete(req: Request, token: str):
    if not current(req):
        return RedirectResponse("/login", status_code=302)
    delete_user(token)
    return RedirectResponse("/?msg=" + urllib.parse.quote("已删除"), status_code=302)


@app.post("/edit/{token}")
def edit(req: Request, token: str, remark: str = Form(...), gb: float = Form(...), days: int = Form(0)):
    if not current(req):
        return RedirectResponse("/login", status_code=302)
    update_user(token, remark.strip(), min(gb, MAX_GB), min(days, MAX_DAYS))
    return RedirectResponse("/?msg=" + urllib.parse.quote(f"已保存「{remark}」的修改"), status_code=302)


def config_filename(remark):
    """下载文件名使用用户名；仅过滤文件系统保留字符，不影响订阅内容。"""
    name = re.sub(r'[\x00-\x1f\x7f\\/:*?"<>|]+', '_', remark or '').strip(' .')
    if name.lower().endswith(('.yaml', '.yml')):
        name = name.rsplit('.', 1)[0].rstrip(' .')
    name = (name[:60].rstrip(' .') or 'config')
    return name + '.yaml'


@app.get("/s/{token}")
def subscribe(token: str):
    u = get_by_token(token)
    if not u:
        return PlainTextResponse("Invalid subscription", status_code=404)
    info = f"upload={u['upload']}; download={u['download']}; total={u['volume']}; expire={u['expiry']}"
    resp = PlainTextResponse(clash_yaml(u), media_type="text/yaml; charset=utf-8")
    # 这几个头都是纯 ASCII，可正常设置
    resp.headers["Subscription-Userinfo"] = info
    resp.headers["Profile-Update-Interval"] = "6"
    filename = config_filename(u["remark"])
    fallback = filename if filename.isascii() else "config.yaml"
    disposition = (f'attachment; filename="{fallback}"; '
                   f"filename*=UTF-8''{urllib.parse.quote(filename, safe='')}")
    resp.headers["Content-Disposition"] = disposition
    # 中文标题不能以 latin-1 编码进 header，改为按 UTF-8 字节直接写入
    resp.raw_headers.append((b"profile-title", u["remark"].encode("utf-8")))
    return resp


@app.get("/s/{token}/yaml")
def sub_yaml(token: str):
    return subscribe(token)


@app.get("/s/{token}/qr")
def sub_qr(token: str):
    url = f"{PUBLIC_BASE}/s/{token}"
    img = qrcode.make(url, box_size=10, border=2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return StreamingResponse(buf, media_type="image/png")


@app.api_route("/dl/{filename}", methods=["GET", "HEAD"])
def dl(filename: str):
    """客户端安装包下载（免登录）。防攻击：服务器同时最多承载 DL_MAX_LOCAL 个下载，
    达到上限或文件缺失时，重定向到 GitHub 官方地址，保护服务器带宽。"""
    global _dl_active
    if filename not in [c[0] for c in CLIENTS]:
        return PlainTextResponse("Not found", status_code=404)
    path = os.path.join(DL_DIR, filename)
    gh = f"{GH_BASE}/{filename}"
    with _dl_lock:
        if _dl_active >= DL_MAX_LOCAL or not os.path.exists(path):
            return RedirectResponse(gh, status_code=302)
        _dl_active += 1

    def stream():
        # 修复：嵌套函数内修改全局计数器必须声明 global，否则 -= 会把它当局部变量抛 UnboundLocalError，
        # 导致计数永远减不掉、下满 DL_MAX_LOCAL 次后所有下载都被迫跳转 GitHub
        global _dl_active
        try:
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(256 * 1024)
                    if not chunk:
                        break
                    yield chunk
        finally:
            with _dl_lock:
                _dl_active -= 1

    return StreamingResponse(stream(), media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "Cache-Control": "no-cache"})


if __name__ == "__main__":
    import uvicorn
    if TLS_CERT and TLS_KEY and os.path.exists(TLS_CERT) and os.path.exists(TLS_KEY):
        uvicorn.run(app, host="0.0.0.0", port=PORT, ssl_certfile=TLS_CERT, ssl_keyfile=TLS_KEY)
    else:
        print("[warn] 未配置 tls_cert/tls_key，以 HTTP 启动；生产建议用 --domain 自动签证或前置反向代理", flush=True)
        uvicorn.run(app, host="0.0.0.0", port=PORT)