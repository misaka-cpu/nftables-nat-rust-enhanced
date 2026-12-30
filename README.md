# nftables-nat-rust-enhanced

CLI-first 的 nftables NAT 转发管理工具，适合个人 VPS 做固定端口转发、DDNS 目标、来源白名单、SNAT、Stats/quota 和安全回滚。

当前稳定版为 **v0.9.4**。本项目在 [arloor/nftables-nat-rust](https://github.com/arloor/nftables-nat-rust) 基础上增强。

[v0.9.4 更新说明](https://github.com/misaka-cpu/nftables-nat-rust-enhanced/releases/tag/v0.9.4) · 修复手动刷新后仍指向旧 IP、并发保存覆盖规则、重复白名单来源失效等 9 个问题。

- release 预编译安装，普通 VPS 不用编译 Rust
- 只管理本项目的 `self-nat` / `self-filter` 表，不 `flush ruleset`
- 应用前 `nft -c` 检查，失败自动回滚
- 单端口 / 端口段，IPv4 / IPv6，TCP / UDP / all

## 快速安装

```bash
curl -fsSL https://raw.githubusercontent.com/misaka-cpu/nftables-nat-rust-enhanced/main/install.sh | bash -s -- --core-only --use-release --version v0.9.4 --enter-menu
```

安装后会部署 `/usr/local/bin/nat` 与 `nat.service`，保留或创建 `/etc/nat.toml` 并启动服务。常用命令：

```bash
nat --menu                              # 进入管理菜单
nat --version                           # 例如 nat v0.9.4
systemctl status nat --no-pager -l
```

常用流程：`nat --menu` → 添加规则 → 等一个检测周期，或 `systemctl restart nat` 立即应用。

推荐系统：Debian 11/12、Ubuntu 20.04/22.04/24.04。其它安装方式（不进菜单、指定版本更新、自建 mirror、离线上传 binary/asset、源码编译）见[更多安装方式](#更多安装方式)。

## 适合场景

- 个人 VPS 端口转发，固定入口端口转发到固定 IP / 域名
- DDNS 目标转发
- 多 IP 机器用 per-rule `snat_ip` 指定出口
- 需要来源白名单、dynamic_whitelist、quota、audit 的自用转发

## 不适合场景

- WebUI 面板、多租户
- 复杂代理分流、多出口负载均衡
- tc/ifb 限速、省市级地域防火墙
- 用户态隧道 / Proxy Protocol / MPTCP
- 替代 Surge / Clash / HAProxy / Realm

本项目只做 Linux nftables DNAT / SNAT 规则管理，不做 TLS 解密，不终止 HTTPS，不做应用层封装。

## 核心功能

| 功能 | 说明 |
|---|---|
| NAT 转发 | 单端口 / 端口段，TCP/UDP/all，IPv4/IPv6，支持本机 redirect |
| 规则编辑 | 增 / 删 / 改 / 启停规则，保存走安全写入 + audit |
| global.enabled | 临时停用 / 恢复本项目所有转发规则，不删配置、不影响 SSH |
| per-rule snat_ip | 指定某条 IPv4 规则固定走某个出口 IP |
| 测试连通性 | nft 应用状态 + 目标连通性 + 本机侧 SNAT/出口诊断 |
| access_control | 来源 IP/CIDR 白名单或黑名单 |
| dynamic_whitelist | 解析自有 DDNS 域名并入来源白名单，还支持读取本机文件 |
| GeoIP | 可选限制转发端口 / SSH 只允许中国大陆 IPv4 |
| egress_control | 限制本机能转发到哪些目标 IP/CIDR |
| Stats / quota | 按规则统计流量，超额自动禁用规则 |
| audit log | 记录配置修改、apply、quota 等事件，敏感字段脱敏 |
| Telegram | 关键事件通知，调用有超时，发送失败时记录警告 |
| SNAT / MSS | 源地址改写（masquerade / fixed / off）与 TCP MSS clamp |
| 安装来源 | release / 自建 mirror / 离线 binary / 离线 asset |

术语：`access_control`=限制谁能访问入口；`dynamic_whitelist`=把 DDNS 解析结果并入来源白名单；`egress_control`=限制能转发到哪里；`last-good`=DNS 临时失败时复用上次成功解析的 IP。

## 快速使用

`nat --menu` 常用入口：

- **添加 / 编辑规则**：增改入口端口、目标、协议、启用状态、备注；添加时尽力用 `ss` 检测入口端口占用。
  菜单 2、3 任意一步单独输入 `0` 或 `q` 即可放弃添加并回到主菜单。备注 `aly-sp-0` 等仍正常保存。
  添加 IPv4 规则时，在“固定出口 IPv4”处直接回车即可沿用全局 SNAT，下一项再填规则备注。IPv6 或双栈规则自动跳过固定出口。单端口或端口段的端口、目标地址、协议、IP 版本和固定出口填错时，只重问出错的项目。
- **测试转发规则连通性**：查看规则是否已应用到 nft、目标 TCP/UDP 连通性，以及 SNAT 出口诊断。
- **查看 Stats 流量统计**：每日 / 每月 / 每规则流量，可设规则配额。
- **白名单 / 黑名单管理**：查看来源策略、查询某来源 IP 是否命中、按确认加入 SSH 来源。
- **高级网络设置**：SNAT 模式、fixed 源 IP、MSS clamp、全局转发开关、时间 / NTP。

完整菜单见 [常用菜单说明](#常用菜单说明)。CLI 改配置时只写 `/etc/nat.toml`，由 `nat.service` 每 `ddns.refresh_interval_seconds`（默认 300 秒）检测并安全应用；刚改完想立即生效用 `systemctl restart nat`。

菜单 9 和后台服务共用刷新锁，后台会核对上次成功应用的脚本。动态白名单单独刷新时沿用已解析的目标，白名单的短周期不会增加这些目标的 DNS 失败次数。

菜单、恢复备份和配额自动写入会通过配置旁的 `.lock` 文件协调。若提示配置已修改，请重新打开对应菜单，确认最新内容后再保存。直接用外部编辑器写文件时请避开其他保存操作。

## 菜单返回与编号

- 主菜单输入 `0` 退出程序。子菜单输入 `0` 返回，输入 `q` 取消当前操作。配额大小允许填 `0`，确认后表示不限流量，在这一项用 `q` 取消。
- 规则、备份、静态 IP 和 DDNS 来源的第一条编号都是 `1`。删除和恢复前请核对确认提示。升级前习惯的编号 `0` 现在只用于返回。
- 在菜单 12 编辑的静态来源必须选 12 保存。临时进入 DDNS 或 SSH 来源页面再返回会保留这些修改。退出整个白名单菜单会放弃未保存的修改。
- 重置今日或本月统计、将配额设为零和覆盖现有 Telegram 凭据均需确认。

## 管理多条转发规则

- 菜单 22 支持按端口、域名、IP 或备注搜索，结果包括已禁用的转发规则。可选编辑、复制、启停、测试连通性或删除。
- 菜单 23 支持多选和范围，自动去重并跳过已是目标状态的规则。确认后一次备份、一次保存。添加和启用都会检查与已启用规则的端口、协议和地址族冲突。菜单 6、23 启用时还会通过 `ss` 检查本机监听，拒绝确认会取消整批。无法执行 `ss` 时会给出提示。
- 菜单 9 可在刷新前查看上次目标域名解析结果、上次成功时间和连续失败次数。启用 `last_good` 时才持久化，旧缓存的未知次数显示为未记录。

例如，在菜单 22 输入 `aly-sp`，选择匹配的规则编号，再选 2 复制。只改入口端口时，其余问题按回车沿用原值。沿用配额设置，副本不会复制流量统计。若入口端口、协议和 IP 版本与已启用规则重叠，可先把副本切为禁用状态。

菜单 23 输入 `1,3-5` 选择第 1、3、4、5 条，输入 `0` 返回。菜单 22 和 23 使用与编辑菜单一致的编号，从 1 开始，按原配置顺序排列。两者都不操作 Drop 过滤规则。取消、输入越界或启用冲突不会写入配置。批量备份可在菜单 11 恢复整份配置。

菜单 9 展示已启用的域名目标，按回车可只看状态并取消刷新。缓存回退会单独标识。解析成功与转发规则应用成功分别记录，配置只读预览不会改变失败次数。

## 预览与检查规则

用有权运行 nftables 的账户执行以下命令。要在应用前检查改动，请使用独立的配置副本，避免运行中的服务自动加载它。

```bash
preview_dir="$(mktemp -d)" || exit 1
nat --toml ./candidate.toml --check-only --output-script "$preview_dir/preview.nft"
```

把 `./candidate.toml` 换成待检查的配置路径。命令生成预览，调用 `nft -c -f` 检查，检查失败时返回非零退出码。它不加载规则，也不刷新动态来源 DDNS 缓存。请检查预览里的来源和目标是否符合预期，语法检查通过不代表公网连通。

已有配置仍可加载。若启用的规则填入 IPv6 地址却指定 IPv4，或相反，预检会报错。用菜单 4 修改目标，或按正确地址族重建该规则。域名和 `all` 不受此项限制。

`--output-script` 只能配合 `--check-only` 使用，已有同名文件会被覆盖。省略它时预览保存在系统临时目录。

## 关键安全设计

- 只管理 `self-nat` / `self-filter` 表，不 `flush ruleset`，不动用户其它 nftables table。
- safe apply：生成规则 → `nft -c` 检查 → 备份当前 ruleset → `nft -f` 应用 → 失败回滚本项目 managed tables。
- 配置写入走 `safe_write_config`，先备份，再通过临时文件、fsync 和 rename 原子替换并记录 audit。删除规则前也会备份，可从菜单 11 恢复整份配置。备份或替换失败时保留旧配置。
- audit log 记录配置修改与自动行为；`bot_token` / `chat_id` 等敏感字段脱敏。
- `global.enabled=false` 只停用本项目转发规则，不影响 SSH，不影响系统其它 nft table。
- 启动时若检测到 `filter FORWARD` 默认 policy 可能影响转发（如 Docker v28），只 WARN 提示，不自动修改非 `self-*` 表。
- 卸载只清理本项目 `self-*` 表，默认保留 `/etc/nat.toml`、Stats、backups。

## 配置示例

默认配置文件 `/etc/nat.toml`，CLI 兼容旧版 `/etc/nat.conf`。最小示例：

```toml
[global]
enabled = true

[[rules]]
type = "single"
sport = 30080
dport = 80
domain = "example.com"
protocol = "tcp"
ip_version = "ipv4"
snat_ip = ""          # 留空走全局 SNAT；填 IPv4 则该规则固定走此出口
comment = "example-http"
enabled = true

[snat]
mode = "masquerade"   # masquerade / fixed / off
fixed_source_ip = ""

[access_control]
mode = "off"          # off / whitelist / blacklist
entries = []
```

完整配置项（dns / ddns / dynamic_whitelist / geoip / egress_control / stats / quota / mss_clamp / last_good / audit / telegram / ui）大多默认关闭或安全默认值，按需在 CLI 对应菜单开启。各功能要点见 [功能说明](#功能说明)。

## 功能说明

### per-rule snat_ip 与双 IP 出口

本工具不改系统默认路由（`ip route` / `ip rule`）；系统默认出口由用户自行设置，本工具只控制本项目转发流量的 nftables SNAT。需要让某条转发规则固定走另一个出口时，在 IPv4 规则里填 `snat_ip = "<出口IP>"`，未填的规则行为不变。`snat_ip` 必须是本机已分配的 IPv4，不支持域名 / CIDR / 端口 / IPv6。

配置后可在「测试转发规则连通性」的「SNAT 出口诊断」段确认：`snat_ip` 是否被识别、nft 中是否生成 `snat to <ip>`、`ip route get from <snat_ip>` 是否正常、`curl --interface <snat_ip>` 观测到的出口 IP。该诊断只做本机侧检查（`ip route` / `curl` 缺失或失败按 WARN），不能替代从公网外部发起的真实入口访问测试。

### SNAT 模式

- `masquerade`（默认）：由 nft 自动选源 IP，适合普通 VPS。
- `fixed`：生成 `snat to <fixed_source_ip>`，仅 IPv4；IPv6 规则回退 masquerade。
- `off`：不生成 POSTROUTING SNAT，需用户自行保证回程路由，仅适合高级用户。

### 来源与目标控制

- `access_control`：来源 IP/CIDR 白名单或黑名单，只作用于本项目转发端口，不影响 SSH。
- `dynamic_whitelist`：定期解析自有 DDNS 域名，把结果并入来源白名单，仅在 `whitelist` 模式参与放行；DNS 失败可用 last-good 来源 IP 兜底。可选 `/24` 扩展（`cidr_expand_ipv4`，默认 `/32`，切换需二次确认）。
- `dynamic_whitelist.file_sources` 读取本机 IP/CIDR 文件，只对本项目的转发端口提供白名单来源。
- `geoip`：可选，仅 IPv4。限制转发端口 / SSH 只允许中国大陆 IPv4（+可选 LAN）。SSH 限制有锁死风险，开启前务必确认。
- `egress_control`：限制本机只能转发到 `allowed_target_cidrs`，防止被当成开放代理。

`whitelist` 模式会合并静态条目、动态 DDNS 和启用的文件来源。来源控制与转发 GeoIP 按 AND 叠加，黑名单优先拒绝，白名单精确放行，GeoIP 地区放行。`egress_control` 是目标限制，独立判断。

GeoIP 默认通过 `cn4_url` 拉取 `cn4.nft` 作为中国大陆 IPv4 set。`cn4_url` 默认值只是一个参考数据源，中国大陆 IP 数据可能存在误差，使用前请自行确认；如需更严格来源，可替换为 APNIC、clang.cn、纯真、ipip.net 或其他你信任的数据源。

### 文件白名单

在现有配置中合并以下字段。若已存在同名 TOML 表，请在原表内修改，保留其他条目。

```toml
[access_control]
mode = "whitelist"

[dynamic_whitelist]
enabled = true
file_sources = ["/var/lib/nft-auth-whitelist/allow.txt"]
```

每行一个 IP 或 CIDR，忽略空行和以 `#` 开头的整行注释。多个文件的重复条目只计一次。文件缺失或为空时，该文件不提供来源，其他有效来源仍可生效。白名单合并后为空时不会生成对应的 DNAT 转发规则。

`resolve_ipv4`、`resolve_ipv6` 和 `use_last_good_on_dns_failure` 同样约束已缓存的域名来源。关闭其中一项后，下一次生成规则就会按新设置过滤。静态和文件来源不受域名解析开关影响。

菜单不允许新增同名同域的重复来源。旧配置中的重复来源按名称和域名合并解析，只要其中一项启用即生效。若要彻底停用该来源，请禁用或移除所有重复项。

启用动态白名单后，不可读的已有文件或非法条目会阻止本轮刷新，保留此前已应用的规则。文件校验先于来源模式判断，即使关闭 `access_control` 也要修正无效文件或移除对应路径。

### last-good / Stats / quota / audit

- `last_good`：DDNS 解析临时失败时复用上次成功 IP，避免一次抖动让规则失效；不绕过 `egress_control` / `access_control` / `geoip`。
- `Stats`：按 `self-filter FORWARD` 的 counter 统计每日 / 每月 / 每规则流量，`traffic_mode` 可选 `both` / `out` / `in`。
- 规则启停或排序变化后，按类型、端口、目标、协议和地址族匹配用量。修改备注、DDNS 解析结果变化不会重置用量。菜单 1 和 8 显示配置编号，禁用规则的用量显示为 `-`。旧版标签无法唯一匹配时保留历史数据，不将其计入某条规则的配额。
- `quota`：基于 Stats，超额后把规则 `enabled` 置 false 写回配置，由 safe apply 在下一轮移除，不直接 `nft -f`、不删规则。
- `audit`：每条一行 JSON（`time` 为 UTC RFC3339），写入失败只 WARN；内置轻量轮转，也可交给系统 logrotate。

### 其它

- `mss_clamp`：可选，对本项目转发的 TCP SYN 写 MSS，缓解隧道 / MTU 异常；默认关闭。
- `Telegram`：仅 HTTP 2xx 且响应中的 `ok` 为 `true` 时确认发送成功。定时流量通知失败后至少等待 5 分钟再尝试，手动测试不受影响。配额超限通知失败会记录审计事件，不自动补发。
- `BBR`：CLI 可开关，只改本项目 `/etc/sysctl.d/99-nat-bbr.conf`，不调用 `sysctl --system`。
- 时间显示：CLI 默认 Asia/Shanghai 24 小时制，状态 / audit 内部存 UTC；不会自动改系统时区。

### Telegram 解析告警

菜单 16 → 4 显示告警状态。启用 Telegram 并配置有效的 `bot_token` 和 `chat_id` 后，会向该聊天发送故障域名和恢复后的 IP。动态白名单还需启用 `dynamic_whitelist.enabled` 和 `notify_on_change`。

- 目标 DDNS 和动态白名单分别计数。每条规则或来源连续 3 轮解析失败时提醒一次，使用上次成功 IP 也算失败。故障持续期间不重复通知。已送达告警后首次解析成功会通知恢复，即使 IP 未变。解析恢复只代表 DNS 成功，实际转发还取决于规则应用和访问策略。
- 自动和手动刷新共用记录，`--check-only` 不计数、不发消息。相同内容会合并，过长时分轮发送。白名单恢复与地址变化合并为一条通知。
- 消息未送达时，至少 5 分钟后在下一次对应的 DNS 刷新中重试。若故障通知尚未送达就已恢复，不再补发这对消息。
- 关闭通知期间，成功解析会清除对应的旧故障，不补发恢复。切换 `chat_id` 后，新聊天从头计数。升级时没有收件人记录的旧告警首次沿用当前聊天。
- 超长来源名称只在通知里缩短，保留域名和恢复 IP。
- 状态文件名分别在 `last_good.file` 和 `dynamic_whitelist.state_file` 后追加 `.alerts.json`，并使用相邻的 `.lock` 文件协调并发刷新。告警记录独立于回退缓存，关闭目标 `last_good` 后仍可告警。

## 常用菜单说明

```text
1) 查看当前转发规则        2) 添加单端口转发       3) 添加端口段转发
4) 编辑现有转发规则        5) 删除转发规则         6) 启用 / 禁用规则
7) 查看当前 nft 规则       8) 查看 Stats 流量统计   9) DDNS 状态与手动刷新
10) 备份当前配置           11) 从备份恢复配置       12) 白名单 / 黑名单管理
13) GeoIP / CN IP 限制     14) 出口目标限制         15) 最近来源 IP 观察
16) BBR / Telegram 状态    17) 测试转发规则连通性    18) 一键更新本项目
19) 卸载 / 清理本项目      20) 高级网络设置          21) 查看审计日志
22) 搜索 / 复制转发规则     23) 批量启用 / 禁用转发规则
0) 退出
```

菜单内输入 `menu` / `main` / `m` 刷新主菜单；`q` / `quit` / `exit` / `0` 退出。「最近来源 IP 观察」只打印 `conntrack` / `nft list` / `journalctl` 命令供手动排查，不自动采集或封禁。

## 故障排查

- **nat.service inactive**：`systemctl status nat --no-pager -l`、`journalctl -u nat -n 120 --no-pager`、`systemctl restart nat`。
- **nft 规则未找到**：`nft list table ip self-nat`；常见原因是服务未运行、规则尚未应用（等一个检测周期）、配置解析失败或 fake-ip 被拒。
- **Stats 为 0**：首次采集建立 baseline；确认 `stats.enabled=true`、有流量经过、`traffic_mode` 符合口径。
- **白名单导致不通**：`whitelist` 模式未命中来源不会匹配规则，检查 `access_control.entries`。
- **文件白名单未生效**。先确认版本、`whitelist` 模式、动态白名单开关和文件路径。来源查询和空名单提示会读取当前文件。菜单反映配置，实际转发取决于最近一次成功应用的规则。用 `--check-only` 查看候选规则，再与当前 nft 规则对照。
- **GLIBC_x.xx not found**：release 与系统 glibc 不兼容，升级 release 或 `bash install.sh --core-only --build-from-source`。
- **release 下载失败**。检查域名解析、网络和版本标签。无法直连 GitHub 时，可按下文使用本地发布包，先用随包提供的 `SHA256SUMS` 核对文件。

## 更多安装方式

不自动进菜单 / 更新到指定版本：

```bash
curl -fsSL https://raw.githubusercontent.com/misaka-cpu/nftables-nat-rust-enhanced/main/install.sh | bash -s -- --core-only --use-release --version v0.9.4
curl -fsSL https://raw.githubusercontent.com/misaka-cpu/nftables-nat-rust-enhanced/main/install.sh | bash -s -- --update --core-only --use-release --version v0.9.4
```

国内机器无法访问 GitHub 时，可先把 `install.sh` 和安装文件通过可信渠道上传，再选下面一种方式。本项目不内置第三方公共 GitHub proxy，也不关闭 TLS 校验。mirror / local 都是供应链敏感路径，安装前建议 `sha256sum` 校验来源。

```bash
# 自建 mirror（按 MIRROR_BASE/VERSION/ASSET 存放 release asset）
bash install.sh --core-only --use-release --version v0.9.4 --mirror-base https://mirror.example.com/nftables-nat-rust-enhanced

# 离线上传 binary
bash install.sh --core-only --local-binary /root/nat

# 离线上传 release asset
bash install.sh --core-only --local-asset /root/nftables-nat-rust-enhanced-linux-amd64.tar.gz

# 源码编译（开发或测试最新 main）
tmp="$(mktemp -d)" && cd "$tmp" && curl -fsSL https://github.com/misaka-cpu/nftables-nat-rust-enhanced/archive/refs/heads/main.tar.gz | tar xz --strip-components=1 && cargo build --release && bash install.sh --core-only
```

安装脚本会拒绝危险 tar 成员（绝对路径、`..`、链接、特殊文件、多个 `nat` 候选）。

## 更新与卸载

- 更新：`nat --menu` → 一键更新本项目（成功后自动重载新版菜单）。更新默认保留 `/etc/nat.toml`、`/etc/nat.conf`、`stats.json`、`backups/`，并在更新前备份旧二进制 / service，失败尝试回滚。
- 卸载：`bash install.sh --uninstall` 或菜单「卸载 / 清理本项目」。默认保留 `/etc/nat.toml`、Stats、backups，完全删除需输入 `DELETE`；只清理本项目 `self-*` 表，不 `flush ruleset`。

## 版本摘要

- **v0.9.4（当前稳定版）** 修复 DDNS 刷新、配置并发保存、白名单、规则冲突、地址族和 Telegram 通知问题。
- **v0.9.3** 增加 Telegram 解析告警和恢复通知。菜单 16 → 4 可查看状态。菜单按功能拆分，原有操作保持不变。
- **v0.9.2** 规则启停后按原规则匹配流量和配额，动态白名单按当前配置读取缓存，统计通知失败后冷却 5 分钟。
- **v0.9.1** 统一菜单返回、重试、列表编号和危险操作确认，保留白名单草稿。
- **v0.9.0** 支持搜索和复制、批量启停、DDNS 解析状态、文件白名单和预览检查。添加规则可逐项重输，删除前自动备份。
- **v0.8.10** 增强转发连通性测试和本机 SNAT 出口诊断。
- **v0.8.9**：新增 per-rule `snat_ip` override，用于双出口转发。
- 更早版本（v0.8.8 编辑规则、v0.8.6 全局开关、v0.8.0 dynamic_whitelist 等）见 [CHANGELOG.md](CHANGELOG.md)。

后续保持 CLI-first / core-only，不做 WebUI、tc/ifb 限速、多租户 / server-agent、数据库存储、DNS 供应商接口。

## 与原项目区别

| 功能 | 原项目 | 本项目 |
|---|---|---|
| 配置格式 | legacy | TOML + legacy 兼容 |
| 安全应用 | 基础 | `nft -c`、备份、失败回滚 |
| 管理范围 | nat 表 | 只管理 `self-nat` / `self-filter` |
| CLI | 基础 | `nat --menu` 运维菜单 |
| DDNS | 基础 | 自动刷新 + fake-ip 保护 |
| Stats / Telegram | 无 | 流量统计 + 定时通知 |
| 来源 / 目标控制 | 无 | access_control + dynamic_whitelist + GeoIP + egress_control |
| 安装 | 源码编译 | release 预编译优先 |

## Acknowledgements

- [arloor/nftables-nat-rust](https://github.com/arloor/nftables-nat-rust)
- [endview/nftpf](https://github.com/endview/nftpf)
- [mora1n/pfwd](https://github.com/mora1n/pfwd)
- [alecthw/chnlist](https://github.com/alecthw/chnlist)：感谢其提供 nftables 配置示例和 `cn4.nft` 使用参考。本项目仅作为可选数据源接入，不代表该项目作者参与、认可或为本项目背书；中国大陆 IP 列表本身请以上游数据源为准。

以上项目提供了设计思路、基础实现参考或 nftables 配置示例。

## License

MIT License。保留原项目版权声明。
