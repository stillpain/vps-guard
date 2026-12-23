# VPS Guard

在 Ubuntu 22.04 / 24.04 上监测公网网卡流量，为多人直连的 VLESS + REALITY TCP 端口提供 Telegram 报警和按来源 IP 临时封禁。无需修改 Xray 配置、提供 UUID 或开放管理端口。

## v1.2.0 · 定位大流量来源

整机连续 3 分钟超过设置阈值后，将从第一分钟开始的所有有效样本按 IP 合并，按累计字节排序。每分钟刷新并保留最近 100 段异常，每类保留前 20 名，Telegram 展示前 5 名。速率按整段时长平均。跌回阈值以下时归档，采样间断、重启和改配置会中断累计。升级前的数据无法追溯。

- 在 VPS 用 `sudo vpsguard heavy` 查最近一段，`sudo vpsguard heavy list` 列出近期编号，`sudo vpsguard heavy 3` 回看第 3 段。Telegram 使用 /heavy 和 /history。原有 top 保留十秒实时视图。
- 连入合计包含可封代理、白名单代理和其他连入，不能重复相加。只有受保护 TCP 端口上的非白名单连入可被代理规则拦截；其他端口、回包不受影响。报警的处理按钮仅针对可封代理来源。不会因为排名靠前就自动封禁。
- 独立内核计数覆盖 22/TCP、受保护代理端口、连接回包和 Guard 已丢弃的字节。已丢弃计入代理总量，网卡差额还可能含未跟踪协议、计数溢出和链路开销。丢弃为全部封禁的合计，不能证明单个 IP 已停止发送。
- 每个地址族、方向和协议最多同时记录 4096 个地址端口组合。单次事件单类超过 65536 个来源时淘汰较小记录并标注排行不完整。来源分散时应看端口合计，不应仅按排名封禁。

## v1.1.0 · 用 Telegram 管理单机或多台 VPS

每台机器都要先安装 VPS Guard。已安装的机器可运行 `sudo vpsguard update`。**只选一台主控机**，建议选网络稳定、可以访问 Telegram 的机器。主控机自己也受监控，在菜单中名为 local。其余节点安装时选 n 跳过 Telegram，已配置的可运行 `sudo vpsguard telegram` 输入 n。不要在多台主控上使用同一个机器人，也不要给此机器人配置 webhook。

### 单机或主控机

1. 先用 `sudo vpsguard telegram` 配置机器人和你本人的正数 Telegram 私聊 ID，已收到测试消息的可跳过。确认 ID 属于自己。该 ID 是唯一管理员，请开启 Telegram 两步验证。
2. 运行 `sudo vpsguard hub`。主控生成专用 Ed25519 密钥并启用开机启动，屏幕会显示一行带限制的公钥。单机使用无需复制。
3. 私聊机器人发送 `/start`。使用按钮或命令 `/status`、`/daily`、`/top`、`/logs`、`/bans`、`/list` 和 `/services`。每天北京时间 09:00 后首次轮询发送全机报告，各节点流量日界按节点本地时区。主控仅向外访问 Telegram，无需开放管理端口。

### 接入另一台 VPS

要求节点已有允许 root 公钥登录的 OpenSSH 服务。如果服务商限制 root 登录，保留现有安全策略，可先单机使用。主控通过 SSH 访问节点，支持自定义端口。只在自己管理的可信节点间使用。

1. 在节点安装相同版本，运行 `sudo cat /etc/ssh/ssh_host_ed25519_key.pub`，保存显示的主机公钥。
2. 在节点用 `sudoedit /root/.ssh/authorized_keys` 在末尾新行加入主控 `sudo vpsguard hub` 输出的 **完整一行**，以 `restrict,command="/usr/local/bin/vpsguard rpc"` 开头。文件不存在可先运行 `sudo install -d -m 700 /root/.ssh`。不要覆盖已有密钥，勿省略限制或只粘贴裸公钥。该密钥只能调用固定的 VPS Guard 操作，不分配终端或转发端口。无需复制任何私钥。
3. 回主控运行 `sudo vpsguard add hk1 你的节点地址 22`，换成实际地址和 SSH 端口。按提示粘贴第 1 步从节点控制台取得的主机公钥。验证成功后节点自动出现在菜单中。名称用小写字母开头，可含数字、下划线和短横线。重复这三步添加更多节点。
4. `sudo vpsguard nodes` 列出节点。移除时先在节点删掉对应的受限公钥，再在主控运行 `sudo vpsguard remove hk1`。卸载主控或节点前同样要撤销公钥。主控专用私钥保存在 /etc/vpsguard，切勿外传。

### 批量操作与安全

- `/nodes` 切换单机，`/use hk1 hk2` 多选，`/use all` 全选（包含 local），`/use local` 返回主控。选择在当前主控进程内持续有效，重启回到 local。普通按钮作用于当前所选机器，报警里的来源按钮会切换至报警节点。
- `/ban 192.0.2.10`、`/dayban 192.0.2.10`、`/unban 192.0.2.10`、`/allow 192.0.2.0/24`、`/unallow 192.0.2.0/24`，以及 `/limits 2 10 60`（单 IP Mbps、整机 Mbps、封禁分钟）。`/disable` 会解封全部并暂停防护，`/enable` 恢复。服务重启仅限 vpsguard、xray、sing-box、x-ui，例如 `/restart xray`。
- 写操作显示目标并要求 90 秒内二次确认。最多并行操作 8 台，逐台返回结果，某台失败不会回滚其他机器。遇到超时先查询实际状态再重试。管理请求记入节点事件和主控日志。封禁会影响共享出口，重启代理会中断连接。
- 节点报警约每分钟由主控取回，首次接入从当时最新事件开始，断线后仅补发最近一小时的事件。主控离线时节点本地防护照常运行。查错用 `sudo journalctl -u vpsguard-bot -n 50`。紧急关闭远程管理用 `sudo systemctl disable --now vpsguard-bot`，并在各节点撤销受限公钥。


## 安装

需要 root、systemd、连接跟踪和可用的 nftables。受限的容器型 VPS 可能没有防火墙权限。先保留一个 SSH 会话，确认可从服务商控制台登录。网络依赖包括 Ubuntu 软件源和 Telegram Bot API。

**单文件安装**　将发布包中的 `vps-guard-v1.2.0.sh` 和同名 `.sha256` 文件上传到 VPS 的同一目录，然后运行以下命令。此方式无需 VPS 访问 GitHub。

```bash
sha256sum -c vps-guard-v1.2.0.sh.sha256 && sudo bash vps-guard-v1.2.0.sh
```

**在线安装**　仅在 [正式版本](https://github.com/stillpain/vps-guard/releases) 已发布后使用。安装器按版本标签下载源码并核对 SHA256。校验文件与代码来自同一仓库，建议先审阅安装脚本并核对可信渠道提供的摘要。

```bash
curl -fsSLo install.sh https://raw.githubusercontent.com/stillpain/vps-guard/main/install.sh && sudo bash install.sh
```

从源码安装可以在仓库目录运行 `sudo bash install.sh --local`。重复安装会保留配置、统计和仍在生效的封禁。安装器只在缺少依赖时调用 apt。支持网络命名空间时，先在隔离的回环接口上验证计数、封禁和解封，再操作宿主机。切换版本前会检查规则，启动失败时尝试恢复原版本。

### 首次配置

1. 核对默认路由对应的公网网卡。多网卡主机只统计选中的一张，避开 Docker 网桥和隧道网卡。
2. 选择客户端连接的 **公网 TCP 端口**，例如 `443,8443`。有端口映射时填写转换之前的端口。安装程序会排除 22 和识别出的 SSH 端口。不要输入管理面板、共享反向代理或 SSH 复用端口。
3. 核对检测出的 SSH 来源并补充白名单。接受单个 IPv4、IPv6 或 CIDR，逗号分隔。自动识别失败时请手填管理 IP。如果平时管理服务器和使用节点的设备共用公网 IP，该出口也会免于自动封禁。
4. 在 Telegram 向 @BotFather 创建机器人，给机器人发 `/start`。在 VPS 提示时输入 Bot Token 和 Chat ID，确认收到测试通知。选择 n 可稍后用 `sudo vpsguard telegram` 配置。请勿把凭据贴到工单、命令行或公开仓库。
5. 安装后等待约 10 秒，运行 `sudo vpsguard top`。没有流量时来源列表为空。

## 如何读告警

- **连入**显示外部发起连接的来源 IP 与公网目标端口。仅将同一来源向所有受保护 TCP 端口发送的入站字节相加。每 10 秒取样，每六次为一窗口，按实际耗时计算 Mbps。连续三个窗口各 ≥ 2 Mbps 时预警，连续五个窗口各达到阈值时封禁 60 分钟。任一窗口低于阈值、采样中断或重启会清零连续计数。
- **回包**显示本机主动连接收到的远端 IP 和远端服务端口。例如代理从网站取回的数据也算网卡入站。回包、UDP 和未选端口参与排行，不触发自动封禁。
- **整机入站**连续三分钟各 ≥ 10 Mbps 会附带整段异常的累计来源报警。单一预警每 15 分钟最多一次。通知通过 HTTPS 发送，包含服务器名称和相关 IP、流量数据。发送失败最多尝试 8 次，队列保留最新 200 条，网络异常不影响本机判断。
- **封禁范围**为该来源到所选 TCP 端口的原始方向数据包，包括已有连接的后续数据。共享 NAT 出口下的用户可能一起受影响。持续上传约 15 MB/分钟就可能触发严格模式。此工具无法识别代理账号或判断流量是否恶意。
- **统计边界**为选定网卡的收发字节。每日数据使用服务器时区和十进制 GB，保留 30 个日历日，跨午夜的十秒样本归到结束日。停机期间不补录。每个方向、协议及地址族最多维护 4096 个 IP 与端口组合，空闲 180 秒回收。集合满、未跟踪流量、分片或其他协议可能造成排行合计小于网卡计数。封禁后的丢包仍可能在上游被计费。带宽被打满时应联系服务商做上游过滤。

## 操作与排错

直接运行 `sudo vpsguard` 打开中文菜单。以下命令均使用示例 IP。

| 命令 | 用途 |
|---|---|
| `sudo vpsguard status` / `watch` / `top` | 当前状态、持续刷新、最近十秒来源排行 |
| `sudo vpsguard daily` / `bans` | 每日统计、封禁与近期事件 |
| `sudo vpsguard ban 192.0.2.10` | 按当前时长临时封禁 |
| `sudo vpsguard unban 192.0.2.10` | 立即解封 |
| `sudo vpsguard allow 2001:db8::/48` | 加入白名单并解除相关封禁 |
| `sudo vpsguard unallow 2001:db8::/48` | 移出白名单 |
| `sudo vpsguard thresholds` | 调整来源和整机阈值、封禁时长 |
| `sudo vpsguard disable` | **紧急解除所有封禁并暂停自动阻断**，保留监测和预警 |
| `sudo vpsguard enable` | 恢复自动阻断 |
| `sudo vpsguard update` | 下载最新正式版本并检查摘要 |
| `sudo vpsguard uninstall` | 输入 DELETE 确认后移除程序、专用表、凭据和本地历史 |

服务由 systemd 管理。状态异常时查看 `sudo journalctl -u vpsguard -n 60 --no-pager`。程序只管理 `inet vpsguard` 表，将规则挂到连接跟踪之后、目的地址转换之前。禁止使用清空全部防火墙规则的命令。停止守护进程后，已有封禁依靠内核超时释放。如需立即恢复且 CLI 损坏，可先执行 `sudo systemctl stop vpsguard`，确认专用表归属后执行 `sudo nft delete table inet vpsguard`。重新启动服务会按本地记录恢复未到期的封禁。

配置在 `/etc/vpsguard/config.json`，权限 0600。更换网卡或代理端口前先执行 disable，再以 root 修改 interface 和 ports，执行 `sudo systemctl restart vpsguard` 并检查状态后 enable。SQLite 数据存于 `/var/lib/vpsguard`，仅记录计数、排行和事件，不记录通信内容。

## 开发与验证

```bash
python3 -m unittest discover -s tests -v
python3 package.py
```

维护者审阅代码后运行 `python3 package.py --refresh` 更新清单及单文件包。线上版本须同步递增 install.sh 中的版本。GitHub Actions 在两种 Ubuntu 版本的临时主机上运行单元测试、隔离双栈网络测试和安装生命周期测试。两套测试都成功后，主分支的发布任务才会创建缺失的版本标签和附件。安装测试仅适合一次性 CI 主机。

参考 [Linux 网卡统计](https://docs.kernel.org/networking/statistics.html)、[nftables 规则与连接方向](https://manpages.ubuntu.com/manpages/jammy/man8/nft.8.html) 和 [Telegram Bot API](https://core.telegram.org/bots/api#sendmessage)。
