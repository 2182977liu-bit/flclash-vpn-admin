# flclash-vpn-admin

一键部署的轻量 VPN 管理台：在 [s-ui](https://github.com/alireza0/s-ui) / [sing-box](https://github.com/SagerNet/sing-box) 之上加一层好用的管理界面，为小团队（约 10 人）提供 **FlClash 订阅、独立流量配额、有效期、到期自动清理**，并内置三条线路自动择优：

- **高速直连**：Hysteria2（UDP 443），网络好时最快
- **稳定直连**：VLESS + Reality + Vision（TCP 443），UDP 被运营商限速时兜底
- **备用线路**（可选）：VLESS + WebSocket + TLS 经 Cloudflare CDN 回源（TCP 2053）

订阅内「自动选择」为 fallback 组：稳定直连可用就一直用，失败才切备用线路，不会来回跳节点。

## 界面预览

| PC 端 | 手机端 |
| --- | --- |
| ![PC 管理台](screenshots/dashboard-pc.png) | ![手机管理台](screenshots/dashboard-mobile.png) |

![登录页与客户端下载](screenshots/login.png)

截图使用演示数据（文档 IP `203.0.113.10`、示例域名、随机演示 token），不含任何真实服务器或个人信息。

## 一键部署

全新 Ubuntu / Debian / CentOS 系 VPS，root 执行一条命令：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/2182977liu-bit/flclash-vpn-admin/main/install.sh)
```

脚本自动完成：安装 s-ui/sing-box 核心 → 安装管理台与依赖 → 生成 Hysteria2 自签证书 → 探测公网 IP → 写配置 → 注册 systemd 服务 → 放行端口 → 打印管理台地址与随机管理员密码。

可选参数：

```bash
# 有域名：自动申请 Let's Encrypt 证书，管理台走 HTTPS（需 80 端口空闲）
bash install.sh --domain admin.example.com

# 已把域名接入 Cloudflare：额外启用 CDN 备用线路
bash install.sh --cdn vpn.example.com

# 更新管理台代码 / 卸载管理台（保留核心与证书）
bash install.sh --update
bash install.sh --uninstall
```

部署后：浏览器打开管理台 → 「新建用户」填备注名、流量配额、有效天数 → 复制订阅链接或扫码导入 [FlClash](https://github.com/chen08209/FlClash)。登录页免登录提供五平台客户端下载，服务器并发下载超过 2 个自动跳转 GitHub 官方源，保护带宽。

## 功能特性

- 管理员登录防爆破：同 IP 连续失败 5 次锁定 10 分钟，经 Cloudflare 时识别 `CF-Connecting-IP`
- 全员共享入站端口，按账号独立流量与有效期；不限速；到期后台自动清理
- 订阅带 `Subscription-Userinfo` 流量/到期头，FlClash 内直接显示用量
- 七平台分流规则（YouTube/Telegram/GitHub/X/Netflix/OpenAI/Google）每日自动更新，国内直连
- 手机端自适应：折叠用户卡、统计卡压缩、操作按钮单行排布；支持白天/黑夜主题
- 安全响应头：HSTS（HTTPS 时）、X-Frame-Options、nosniff、Referrer-Policy
- 增删改用户热重载 sing-box 核心，约 1–2 秒瞬断，订阅链接不变

## 架构

```
FlClash 客户端
   ├─ UDP 443  Hysteria2 ─────────────┐
   ├─ TCP 443  VLESS+Reality ─────────┼─→ sing-box 核心（由 s-ui 托管）─→ 目标网站
   └─ TCP 443  CF 橙云 ─→ TCP 2053 ───┘        ↑ 配置来自 s-ui 数据库
                                              ↑ 本管理台读写数据库并热重载
浏览器 ─→ 本管理台 (FastAPI, 8443) ─→ 账号 / 订阅 / 二维码 / 客户端下载
```

本仓库只包含管理台这一层（`app.py` 单文件）与部署脚本；代理核心、协议实现、客户端、分流规则全部复用成熟开源项目，见文末致谢。

## 配置说明

配置优先级：环境变量（键名大写）> `config.json` > 代码默认值。示例见 `config.example.json`。

| 键 | 说明 | 默认 |
| --- | --- | --- |
| `server_ip` | 服务器公网 IP，写入订阅节点地址 | 文档 IP，部署时自动探测 |
| `pin_sha256` | Hysteria2 自签证书 SHA256 pin（base64） | 部署时自动计算 |
| `port` | 管理台监听端口 | 8443 |
| `public_base` | 订阅链接对外前缀 | `http://IP:8443` |
| `admin_host` | 管理台域名（用于默认 public_base） | 示例域名 |
| `cdn_host` | CDN 回源域名；留空则不生成 CDN 线路 | 空 |
| `cdn_port` / `cdn_ws_path` | CDN 回源端口与 WS 路径 | 2053 / `/cdn-ws` |
| `reality_sni` | Reality 伪装目标站点 | `www.microsoft.com` |
| `tls_cert` / `tls_key` | 管理台 HTTPS 证书；留空以 HTTP 启动 | 空 |
| `node_region` | 直连节点地域备注 | 直连 |

## 启用 Cloudflare CDN 备用线路（可选）

1. 域名 NS 接入 Cloudflare，添加 `vpn.example.com` A 记录指向服务器并开橙云。
2. Cloudflare SSL/TLS 设为 **Full**。
3. 加 Origin Rule：主机名等于 `vpn.example.com` 时回源端口改为 **2053**。
4. 服务器安全组放行 TCP 2053；安装时加 `--cdn vpn.example.com`（或事后在 `config.json` 补 `cdn_host` 并重启）。

移动等运营商晚高峰可能限速国际 UDP，此时订阅会自动落到 TCP/CDN；若仍慢，属跨境线路问题，可考虑优化线路（CN2 GIA）或中转，与本软件无关。

## 安全提示

- 无域名默认 HTTP 管理台：请务必在云安全组把 8443 限制到自己的出口 IP，或尽快用 `--domain` 升级 HTTPS。
- s-ui 原生面板被脚本固定到 2095/2096 并尽量仅本机可达；日常只需本管理台。
- `config.json`、`admin.db`、`reality.json`、`.session_secret`、`admin_credentials.txt` 均为敏感文件，已列入 `.gitignore`，不要提交或外发。
- 服务器建议另配 fail2ban 与系统自动安全更新。

## 目录结构

```
app.py               管理台全部后端与页面（单文件）
install.sh           一键部署 / 更新 / 卸载
requirements.txt     Python 依赖
config.example.json  配置示例
screenshots/         演示界面截图（无敏感信息）
```

## 致谢

- [s-ui](https://github.com/alireza0/s-ui) 与 [sing-box](https://github.com/SagerNet/sing-box)：面板与代理核心
- [FlClash](https://github.com/chen08209/FlClash) / [mihomo](https://github.com/MetaCubeX/mihomo)：客户端与内核
- [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)：分流规则集

## License

[MIT](LICENSE)