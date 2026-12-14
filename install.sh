#!/usr/bin/env bash
# =============================================================================
# flclash-vpn-admin 一键部署脚本
#
# 用法（root 执行）：
#   bash install.sh                 # 最简安装：HTTP 管理台 + 两条直连线路
#   bash install.sh --domain a.com  # 额外自动申请 Let's Encrypt 证书，HTTPS 管理台
#   bash install.sh --cdn vpn.a.com # 额外启用 Cloudflare CDN 备用线路（需先把域名接入 CF）
#   bash install.sh --update        # 只更新管理台代码并重启
#   bash install.sh --uninstall     # 卸载管理台（保留 s-ui 与证书）
#
# 安装完成后会打印：管理台地址、管理员账号密码、下一步操作。
# =============================================================================
set -euo pipefail

REPO_BASE="${REPO_BASE:-https://raw.githubusercontent.com/2182977liu-bit/flclash-vpn-admin/main}"
BASE=/opt/vpnadmin
DOMAIN=""
CDN_HOST=""
PORT=8443
MODE=install

# ---- 解析参数 ----
while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --cdn)    CDN_HOST="$2"; shift 2 ;;
    --port)   PORT="$2"; shift 2 ;;
    --update) MODE=update; shift ;;
    --uninstall) MODE=uninstall; shift ;;
    *) echo "未知参数: $1"; exit 1 ;;
  esac
done

# ---- 必须 root ----
if [[ $EUID -ne 0 ]]; then echo "请用 root 运行：sudo bash install.sh"; exit 1; fi

# ---- 卸载分支：停服务、删目录，保留 s-ui 核心与证书，便于以后重装 ----
if [[ "$MODE" == uninstall ]]; then
  systemctl disable --now vpnadmin 2>/dev/null || true
  rm -f /etc/systemd/system/vpnadmin.service
  systemctl daemon-reload
  rm -rf "$BASE"
  echo "已卸载管理台。s-ui / sing-box 与证书保留，如需彻底清理请手动处理。"
  exit 0
fi

# ---- 识别包管理器并安装基础依赖 ----
install_deps() {
  if command -v apt-get >/dev/null; then
    apt-get update -y
    apt-get install -y curl tar openssl python3 python3-venv python3-pip
  elif command -v dnf >/dev/null; then
    dnf install -y curl tar openssl python3 python3-pip
  elif command -v yum >/dev/null; then
    yum install -y curl tar openssl python3 python3-pip
  else
    echo "不支持的发行版：请手动安装 curl tar openssl python3 python3-venv python3-pip"; exit 1
  fi
}

# ---- 更新分支：拉最新代码、补依赖、重启 ----
if [[ "$MODE" == update ]]; then
  curl -fsSL "$REPO_BASE/app.py" -o "$BASE/app.py"
  curl -fsSL "$REPO_BASE/requirements.txt" -o "$BASE/requirements.txt"
  "$BASE/venv/bin/pip" install -q -r "$BASE/requirements.txt"
  systemctl restart vpnadmin
  echo "更新完成，管理台已重启。"
  exit 0
fi

install_deps

# ---- 安装 s-ui（自带 sing-box 核心）。管道喂 n 跳过交互，采用随机面板凭据 ----
if [[ ! -x /usr/local/s-ui/sui ]]; then
  echo "==> 安装 s-ui / sing-box 核心..."
  printf 'n\n' | SUI_LANG=zhcn bash <(curl -Ls https://raw.githubusercontent.com/alireza0/s-ui/master/install.sh)
else
  echo "==> 检测到已安装 s-ui，跳过核心安装"
fi

# ---- 把 s-ui 原生面板固定到 2095/2096 并尽量只允许本机访问（日常只用本管理台） ----
/usr/local/s-ui/sui setting -port 2095 -subPort 2096 >/dev/null 2>&1 || true
if command -v ufw >/dev/null && ufw status | grep -q active; then
  ufw deny 2095/tcp >/dev/null 2>&1 || true
  ufw deny 2096/tcp >/dev/null 2>&1 || true
else
  iptables -I INPUT ! -i lo -p tcp -m multiport --dports 2095,2096 -j DROP 2>/dev/null || true
fi

# ---- 准备目录与代码 ----
mkdir -p "$BASE" /etc/hysteria
curl -fsSL "$REPO_BASE/app.py" -o "$BASE/app.py"
curl -fsSL "$REPO_BASE/requirements.txt" -o "$BASE/requirements.txt"

# ---- Python 虚拟环境与依赖 ----
if [[ ! -x "$BASE/venv/bin/python" ]]; then
  python3 -m venv "$BASE/venv"
fi
"$BASE/venv/bin/pip" install -q --upgrade pip
"$BASE/venv/bin/pip" install -q -r "$BASE/requirements.txt"

# ---- Hysteria2 自签证书（客户端 skip-cert-verify，无需域名）----
if [[ ! -f /etc/hysteria/server.crt ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout /etc/hysteria/server.key -out /etc/hysteria/server.crt \
    -days 3650 -subj "/CN=example.com" >/dev/null 2>&1
fi
# 证书 SHA256 pin（base64），写入订阅分享链接供校验自签证书
PIN=$(openssl x509 -in /etc/hysteria/server.crt -outform der | openssl dgst -sha256 -binary | base64 -w0)

# ---- 自动探测公网 IP ----
SERVER_IP=$(curl -fsSL -m 10 https://api.ipify.org || curl -fsSL -m 10 https://ifconfig.me || echo "127.0.0.1")

# ---- 可选：--domain 自动申请并安装 Let's Encrypt 证书（standalone 需 80 端口空闲）----
TLS_CERT=""
TLS_KEY=""
PUBLIC_BASE="http://${SERVER_IP}:${PORT}"
if [[ -n "$DOMAIN" ]]; then
  echo "==> 为 $DOMAIN 申请 HTTPS 证书（需 80 端口可达且空闲）..."
  if [[ ! -x /root/.acme.sh/acme.sh ]]; then
    curl -fsSL https://get.acme.sh | sh -s email=admin@"$DOMAIN" >/dev/null 2>&1
  fi
  /root/.acme.sh/acme.sh --issue --standalone -d "$DOMAIN" --keylength ec-256 \
    || /root/.acme.sh/acme.sh --renew -d "$DOMAIN" --ecc --force
  mkdir -p "$BASE/tls"
  /root/.acme.sh/acme.sh --install-cert -d "$DOMAIN" --ecc \
    --fullchain-file "$BASE/tls/fullchain.cer" \
    --key-file "$BASE/tls/private.key" \
    --reloadcmd "systemctl restart vpnadmin"
  TLS_CERT="$BASE/tls/fullchain.cer"
  TLS_KEY="$BASE/tls/private.key"
  PUBLIC_BASE="https://${DOMAIN}"
fi

# ---- 生成 config.json（已存在则保留用户改动，只补缺失键）----
python3 - "$BASE" "$SERVER_IP" "$PIN" "$PORT" "$PUBLIC_BASE" "$DOMAIN" "$CDN_HOST" "$TLS_CERT" "$TLS_KEY" <<'PY'
import json, os, sys
base, ip, pin, port, pub, domain, cdn, cert, key = sys.argv[1:10]
p = os.path.join(base, "config.json")
conf = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}
conf.setdefault("server_ip", ip)
conf.setdefault("pin_sha256", pin)
conf.setdefault("port", int(port))
conf.setdefault("public_base", pub)
conf.setdefault("admin_host", domain or ip)
conf.setdefault("node_region", "直连")
if cdn:
    conf.setdefault("cdn_host", cdn)
if cert and key:
    conf.setdefault("tls_cert", cert)
    conf.setdefault("tls_key", key)
json.dump(conf, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("config.json 已写入:", p)
PY

# ---- systemd 服务：开机自启、崩溃自动拉起 ----
cat > /etc/systemd/system/vpnadmin.service <<EOF
[Unit]
Description=flclash-vpn-admin panel
After=network.target s-ui.service

[Service]
Type=simple
WorkingDirectory=$BASE
ExecStart=$BASE/venv/bin/python $BASE/app.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now vpnadmin

# ---- 放行主端口（ufw 活跃时；云安全组需自行放行 443/tcp+udp、8443/tcp、2053/tcp）----
if command -v ufw >/dev/null && ufw status | grep -q active; then
  ufw allow 443/tcp >/dev/null 2>&1 || true
  ufw allow 443/udp >/dev/null 2>&1 || true
  ufw allow "${PORT}/tcp" >/dev/null 2>&1 || true
  [[ -n "$CDN_HOST" ]] && { ufw allow 2053/tcp >/dev/null 2>&1 || true; }
fi

# ---- 等待管理台就绪并打印结果 ----
sleep 3
systemctl is-active vpnadmin >/dev/null || { journalctl -u vpnadmin -n 30 --no-pager; exit 1; }
echo
echo "================ 部署完成 ================"
cat "$BASE/admin_credentials.txt"
echo "管理台地址: $PUBLIC_BASE"
echo "下一步: 浏览器打开管理台 → 新建用户 → 复制订阅链接导入 FlClash"
if [[ -z "$DOMAIN" ]]; then
  echo "提示: 当前为 HTTP。加域名 HTTPS 可执行: bash install.sh --domain 你的域名"
fi
if [[ -n "$CDN_HOST" ]]; then
  echo "提示: CDN 需在 Cloudflare 把 $CDN_HOST 橙云代理，并加 Origin Rule 回源到本机 2053，SSL 设 Full"
fi
echo "=========================================="