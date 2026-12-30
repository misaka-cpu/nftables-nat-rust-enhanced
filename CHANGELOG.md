# Changelog

本文件保存详细版本历史。README 只保留最近版本摘要。

## v0.9.4（当前稳定版）

- 手动刷新和后台服务共用刷新锁，核对上一次成功应用的脚本摘要。菜单 9 临时切换目标后，后台能按最新解析结果纠正实际转发。
- 菜单保存、备份恢复和配额自动停用写入前核对文件版本，发现并发修改时保留较新的配置。静态来源草稿也会检查冲突。
- 新增来源时拒绝同名同域的重复项。旧配置中任一重复项启用即生效，每轮只解析一次，避免漏放行和重复变更提醒。
- 菜单 2、3 检查与已启用规则的入口端口、协议和 IP 版本重叠，包括单端口与端口段交叉。
- 添加、编辑、复制和启用时检查目标 IP 和地址族。旧配置仍可加载，`--check-only` 会对已启用的错配规则报错。
- 关闭 Telegram 或白名单变更通知期间，成功解析会静默结束旧故障。切换聊天后重新计数。
- 单独刷新动态白名单时复用已解析的目标，保留目标 DDNS 的刷新周期和故障计数。
- 菜单 6、23 启用规则时检查本机端口监听。拒绝冲突提示会取消整批操作。
- 通知中缩短过长的白名单来源名称，保留域名和恢复地址，配置中的名称保持完整。

## v0.9.3

- 目标 DDNS 和动态白名单连续 3 次解析失败后通过 Telegram 告警一次，恢复后通知一次。支持缓存回退、跨进程去重和发送失败后至少 5 分钟的重试间隔。
- 短暂解析失败后恢复原白名单来源不再误报地址变化。菜单 16 → 4 显示告警状态和重试规则。
- 将规则管理、流量配额、DDNS、来源控制、网络设置、通知、连通性检查等菜单和对应测试分模块维护。保留原菜单编号、返回方式和配置格式。

## v0.9.2

- 修复禁用前一条规则后，下一条规则可能继承其流量并被误停的问题。规则启停或排序变化后，按原规则匹配日、月和累计用量及通知去重记录。应用成功后从零计入新计数器的首段流量，统计文件采用原子写入。
- 菜单 1、8 → 3 和 8 → 4 共用配额读数。禁用规则显示 `-`，设置配额时审计日志区分配置下标和实际计数器编号。
- 旧版流量标签仅在能唯一匹配时迁移，歧义记录保留在历史统计中。已经混在同一条记录中的旧用量无法拆分。
- 动态白名单按当前 IPv4、IPv6 和 DNS 失败回退设置过滤缓存。来源查询、空名单提醒与规则生成使用相同的结果，静态和文件来源保持独立。
- Telegram 通知同时检查 HTTP 状态和 API 确认。定时统计推送失败后冷却 5 分钟，手动测试仍可立即执行。超限通知发送失败不再标记为已发送。

## v0.9.1

- 菜单 2、3 添加转发规则时，在任意一步输入 `0` 或 `q` 可直接回到主菜单。编辑、复制和设置中的无效输入可原地重输。
- 规则、备份和白名单列表统一从 1 编号。删除或切换 DDNS 来源时，`0` 不会再选中第一条。搜索和连通性测试沿用原规则编号，内部统计 ID 保持不变。
- 删除、清空、重置统计以及覆盖已有 Telegram 凭据前增加或保留确认。配额大小允许填 `0`，确认后表示不限流量，按 `q` 可取消。
- 菜单 12 进入动态白名单或 SSH 来源页面再返回，会保留未保存的静态条目。静态条目需要选择 12 保存，已确认的 DDNS 和 SSH 来源操作仍独立保存。

## v0.9.0

- 菜单 22 支持按端口、域名、IP 或备注搜索，结果包括已禁用的转发规则。可选编辑、复制、启停、测试连通性或删除。
- 菜单 23 支持多选和范围，自动去重并跳过已是目标状态的规则。确认后一次备份、一次保存。单条和批量启用都会检查与其他已启用规则的冲突。
- 菜单 9 可在刷新前查看上次目标域名解析结果、上次成功时间和连续失败次数。启用 `last_good` 时才持久化，旧缓存的未知次数显示为未记录。
- 自动刷新无法创建规则脚本时停止本轮应用，避免继续加载旧脚本。
- `dynamic_whitelist.file_sources` 可读取多个本地 IP/CIDR 文件，配合 `nft-auth-whitelist` 使用。默认未配置文件。启用后，白名单模式会合并文件、静态和 DDNS 来源。缺失或空文件不提供来源，无效或不可读的已有文件会阻止本轮刷新。
- 修复不同文件含有相同有效条目时，后一个文件被误报为空的问题。
- 新增 `--check-only`，生成预览并执行 `nft -c -f`，不应用规则。可用 `--output-script` 指定独立的预览路径，检查失败时返回非零退出码。
- 菜单来源查询和空名单检查纳入文件白名单，读取错误时显示原因。
- 添加单端口或端口段规则时，端口、目标地址、协议、IP 版本或固定出口填错可原地重输。IPv4 规则的固定出口留空后即可填写备注，IPv6 和双栈规则直接跳到备注。
- 删除前自动备份配置，备份失败保留原文件。自动备份文件名增加纳秒，避免连续操作覆盖。

## v0.8.10

- 「测试转发规则连通性」新增「SNAT 出口诊断」段：展示 SNAT 模式、per-rule `snat_ip`、POSTROUTING 动作、nft 中 `snat to <ip>` 是否存在、系统默认出口 IP、`ip route get from <snat_ip>` 与可选的 `curl --interface <snat_ip>` 出口 IP 测试，以及目标连通性。
- 复用现有连通性测试入口与判定逻辑；未配置 `snat_ip` 的规则显示 `default` 并跳过 `snat_ip` 专属检查；`ip route` / `curl` 缺失或失败按 WARN 处理，不修改任何路由 / 规则 / 配置。
- 本机侧诊断检查本机配置、nftables 规则、SNAT 出口和目标连通性；它不能替代从公网外部发起的真实入口访问测试。

## v0.8.9

- 新增可选 per-rule `snat_ip`，用于双出口转发场景。
- `snat_ip` 为空或未配置时保持旧规则行为不变；配置 IPv4 literal 时仅该条转发规则的 POSTROUTING 使用 `snat to <snat_ip>`。
- CLI 添加 / 编辑 / 查看规则支持 `snat_ip`；配置校验拒绝域名、CIDR、IPv6、带端口或带空格的值。

## v0.8.8

- 新增 CLI「编辑现有转发规则」入口，可修改入口端口 / 端口段、目标地址、目标端口、协议、启用状态和备注。
- 编辑保存统一走 `safe_write_config`、配置备份和 `rule.edit` audit；修改入口端口或协议时会做本机端口占用检测和规则冲突检测。
- 编辑 target / sport / dport / protocol 后会按现有 last-good rule_key / prune 机制避免旧缓存误复用；不改 Stats / quota 的 rule_id 对齐策略。

## v0.8.7

- 修复 disabled 规则位于启用规则之前时 Stats / quota 的 `rule_id` 对齐问题（与 nft 计数器口径统一为「启用规则序号」）。

## v0.8.6

- 新增 `[global] enabled` 全局转发开关，可临时停用 / 恢复本项目所有转发规则生成，不删除规则配置。
- `global.enabled=false` 时仍保留 managed table 基础结构，不生成 DNAT/SNAT 转发规则，不影响 SSH 和系统其他 nft table。
- 白名单 / 黑名单管理新增「检测当前 SSH 来源 IP」，只提示并在用户确认后手动加入静态 entries；blacklist 模式下拒绝添加以避免误封。
- 来源策略摘要新增 `global forwarding` 状态、global disabled 提示、whitelist 空白名单 warning、dynamic whitelist 非 whitelist 模式提示。
- 测试转发规则连通性在 global disabled 时直接给 warning，不继续给出误导性的 nft 应用判断。

## v0.8.5

- 白名单 / 黑名单管理新增「查询来源 IP 命中情况」只读诊断入口。
- 来源策略摘要显示静态 entries、dynamic_whitelist current/stale、`cidr_expand_ipv4`、GeoIP forward / SSH GeoIP。
- 设置 whitelist 时增加空白名单防锁死提示，强制继续会写 `access_control.whitelist.empty_override` audit warning。
- README 增加「来源白名单排查」，明确来源限制与 `egress_control` 目标限制的边界。

## v0.8.4

- `prepare::check_and_prepare` 对 Docker v28 / FORWARD policy 只检测并 WARN，不再自动修改非 `self-*` 表。
- 本地源码构建未注入 release tag 时 `nat --version` 显示 `dev`，release 构建仍显示注入的 tag。
- release / local asset 解压前统一校验 tar 成员，拒绝绝对路径、`..`、链接、特殊文件和多个 `nat` 候选。
- dynamic_whitelist 同名域名变更后 DNS 失败不再复用旧域名 last-good 来源 IP，并写 prune audit。

## v0.8.3

- install.sh 新增 `--mirror-base`，支持使用自建 mirror 下载 release asset，mirror 下载失败会明确提示并 fallback GitHub。
- install.sh 新增 `--local-binary` / `--local-asset`，支持手动上传二进制或 release tar.gz 后离线安装，`--update --core-only` 同样支持。
- README 增加国内机器无法访问 GitHub 时的安装方式，并提醒 mirror / local 安装路径需要校验来源和 SHA256。

## v0.8.2

- dynamic_whitelist 新增可选 IPv4 `/24` 扩展模式 `cidr_expand_ipv4`，默认 `/32` 精确 IP 行为不变；非 `32` / `24` 的值在配置校验和 CLI 两侧都会被拒绝。
- state 文件新增 `raw_ips` / `effective_sources` / `cidr_expand_ipv4` 字段，旧 state 兼容读取、即时重算，模式切换不保留旧网段、不无限累计。
- CLI 切换 `/24` 二次确认；audit / Telegram 记录原始与扩展后的来源，只在 `effective_sources` 变化时通知。

## v0.8.1

- CLI 白名单 / 黑名单管理与动态 DDNS 来源白名单子菜单的展示层级优化，不改 nft / safe apply / 组合策略。

## v0.8.0

- 新增动态 DDNS 来源白名单（`dynamic_whitelist`）：定期解析用户已有 DDNS 域名并把 A 记录并入来源白名单；默认 disabled、默认 IPv4、独立 state 文件。
- DNS 失败时可临时保留 last-good 来源 IP（标记 `stale`），不无限累计、不在无结果时开放所有来源。
- 只在 `access_control.mode = "whitelist"` 时合并静态白名单 + dynamic whitelist，不影响 `egress_control` / 目标 DDNS / SSH GeoIP / SNAT / MSS / quota / stats。

## v0.7.x

- 维护性重构：拆分 `main.rs` / `menu.rs`（safe apply、quota loop、runtime、telegram、update、audit_view、backup 等模块化），行为与 v0.6.x 完全一致。
- safe apply 用稳定 FNV-1a 64-bit hash（`nat_common::stable_script_hash`）判断脚本是否变化，audit `apply.*` 新增 `script_hash` 字段。
- 统一 `safe_write_config`（备份 → tmp+fsync → rename → audit）；删除规则默认 `backup_skipped`。
- 保存提示按 reason 分流（影响 / 不影响 nft 两类）。
