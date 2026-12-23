# FLUX 中转服务

将 FLUX 0.1.0 接入已有 Nginx HTTPS 站点的 `/flux/` 路径。仅用于经双方同意的设备配对。接收端确认后，发送端才能发送加密消息。本仓库仅提供服务端，手机应用另行安装。

## 一行安装

在目标 Linux 主机的 **root 终端**执行。先将以下命令末尾的 `example.com 443 /` 换成自己的域名、HTTPS 端口和站点检查路径。检查路径默认是 `/`，可以填一个原本可访问且返回状态稳定的页面，如 `/dashboard/`。

```bash
( set -e; f=$(mktemp); trap 'rm -f "$f"' EXIT; curl -qfsSL --proto '=https' --retry 3 --max-time 120 https://raw.githubusercontent.com/linshaocong2006/flux-relay/4c77a31b7ecafc21a4f29a13455ef8a16756c729/install.sh -o "$f"; echo "0bf7c297b40493af14ede830df8283c0896d19e3204e23e487e9c014cf79c7a4  $f" | sha256sum -c -; bash "$f" --install example.com 443 / )
```

此命令下载[固定版本的完整脚本](https://raw.githubusercontent.com/linshaocong2006/flux-relay/4c77a31b7ecafc21a4f29a13455ef8a16756c729/install.sh)，核对 SHA-256 后才执行。服务文件已内嵌，安装过程中不再拉取其他代码。只想检查环境时，把命令中的 `--install` 改成 `--check`。

## 主机要求

- 已经运行系统 Nginx 和 systemd。需要 Bash、curl、sha256sum、系统 Python 3.9 或更高版本（含 sqlite3）、useradd、getent、runuser 和 install。
- 证书链和域名应能通过本机校验。站点配置应位于 `/etc/nginx` 下，使用明确的 `server_name` 和 `listen … ssl`。只匹配唯一的单域名、单端口 HTTPS 块，要求本机通过回环地址可达。
- 初次安装要求 `/flux/health` 返回 404 或 410。多域名、重复配置或路径冲突时会停止。遇到异常请检查错误提示和 `nginx -t`，请勿关闭 TLS 验证。
- 本机 `127.0.0.1:18746` 须空闲。保留现有防火墙设置，无需对公网开放此端口。

## 安装后

1. 两台手机分别访问 `https://example.com:443/flux/health`。看到 `{"service":"FLUX","version":1}` 即表示该手机能够访问中转。服务器上的自检只验证本机路径。
2. 将终端最后一行的完整一次性邀请粘贴到 **Receive** 的第一个输入框，第二个留空。有效期为 15 分钟。不要将邀请上传至 GitHub、粘贴到浏览器或发在截图里。
3. 在 **Send** 填入 `https://example.com:443/flux` 和接收端生成的配对码。两端的 8 位标识一致后再确认。接收端开始接收后，发送端选择要分享的应用并授权，点击 **Start sharing**。先用 **Send test notification** 验证。
4. 服务端每对设备最多缓存 2,000 条未确认消息，最长保留 7 天。中转能看到连接时间和数据量。接收端已保存的历史记录由本机管理。

## 管理

```bash
fluxctl status
fluxctl list
fluxctl invite https://example.com:443/flux
```

`fluxctl invite` 会生成新的一次性邀请。若设备丢失，用 `fluxctl list` 查看编号，然后运行 `fluxctl revoke 编号` 撤销该配对，同时清理尚未确认的队列。接收手机的本地记录不受影响。

## 变更和回退

脚本创建 `flux-relay` 系统账户、`flux-relay.service`、`/opt/flux-relay`、`/var/lib/flux-relay` 和 `/usr/local/bin/fluxctl`。首次修改站点前会在 `/var/backups/flux-us/` 留下备份，再添加一行 include，测试配置并重载 Nginx。若语法检查、重载或接入验证失败，脚本会尝试恢复原配置。期间请避免同时编辑站点。

- 重复安装会核对已有文件、测试站点并生成新邀请。若其他程序重写站点导致接入行消失，可再运行安装命令恢复入口。
- 撤下 HTTPS 入口时，将安装命令中的 `--install` 换成 `--rollback`。脚本仅移除自己标记的那一行，保留服务和数据库。
- 如还需停止本机服务，执行 `systemctl disable --now flux-relay.service`。
- 若恢复时遇到其他程序同时修改配置，先对照备份核实差异，避免直接覆盖新的更改。
