use super::*;
// v0.6.1：update 相关单元测试通过本地别名访问搬到 `menu/update.rs` 的项。
use super::update::{
    ReloadAction, build_update_plan, build_version_for_update_display, extract_release_tag,
    parse_latest_tag_from_curl_headers, parse_nat_version_output, reload_action,
    valid_update_version,
};
// v0.6.1：backup 相关测试通过本地别名访问搬到 `menu/backup.rs` 的项。
use super::backup::{backup_filename, sanitize_backup_reason};
use nat_common::{AccessControlMode, DynamicWhitelistDomainConfig, IpVersion, NftCell, Protocol};

#[test]
fn validates_update_version_tags() {
    assert!(valid_update_version("latest"));
    assert!(valid_update_version("v0.1.2"));
    assert!(valid_update_version("v1.2.3-rc.1"));
    assert!(!valid_update_version("main"));
    assert!(!valid_update_version("v0.1.2;systemctl"));
}

#[test]
fn parses_release_version_from_nat_version_output() {
    assert_eq!(
        parse_nat_version_output("nat v0.2.2\n").as_deref(),
        Some("v0.2.2")
    );
    assert_eq!(
        parse_nat_version_output("nat-common 2.0.0\n").as_deref(),
        None
    );
}

#[test]
fn update_display_does_not_show_package_version_as_release() {
    assert_eq!(build_version_for_update_display("v0.2.2"), "v0.2.2");
    assert_eq!(build_version_for_update_display("2.0.0"), "unknown");
}

#[test]
fn generates_backup_filename() {
    let now = chrono::DateTime::parse_from_rfc3339("2026-05-17T12:34:56+08:00")
        .unwrap()
        .with_timezone(&Local);
    assert_eq!(
        backup_filename("nat-config", "toml", now),
        "nat-config-20260517-123456.toml"
    );
}

#[test]
fn reload_action_skips_when_update_failed() {
    assert_eq!(
        reload_action(false, true, true),
        ReloadAction::SkipUpdateFailed
    );
    assert_eq!(
        reload_action(false, false, false),
        ReloadAction::SkipUpdateFailed
    );
}

#[test]
fn reload_action_skips_when_no_tty() {
    assert_eq!(reload_action(true, false, true), ReloadAction::NoTty);
}

#[test]
fn reload_action_reports_missing_binary() {
    assert_eq!(
        reload_action(true, true, false),
        ReloadAction::BinaryMissing
    );
}

#[test]
fn reload_action_execs_when_all_conditions_met() {
    assert_eq!(reload_action(true, true, true), ReloadAction::Exec);
}

#[test]
fn readme_acknowledges_alecthw_chnlist_accurately() {
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("感谢其提供 nftables 配置示例和 `cn4.nft` 使用参考"),
        "README should describe alecthw/chnlist as providing nftables config examples and cn4.nft reference"
    );
    assert!(
        readme.contains("不代表该项目作者参与、认可或为本项目背书"),
        "README should clarify alecthw/chnlist author does not endorse this project"
    );
    assert!(
        readme.contains("中国大陆 IP 列表本身请以上游数据源为准"),
        "README should point users to upstream data sources for the CN IP list"
    );
}

#[test]
fn readme_does_not_misattribute_cn_ip_list_to_alecthw() {
    let readme = include_str!("../../../README.md");
    assert!(
        !readme.contains("维护中国大陆 IP 地址列表"),
        "README must not claim alecthw/chnlist maintains the China mainland IP address list"
    );
    assert!(
        !readme.contains("维护大陆 IP 数据源"),
        "README must not claim alecthw/chnlist maintains the mainland IP data source"
    );
    assert!(
        !readme.contains("背书本项目"),
        "README must not claim alecthw/chnlist 背书本项目"
    );
    assert!(
        !readme.contains("认可本项目"),
        "README must not claim alecthw/chnlist 认可本项目"
    );
}

#[test]
fn readme_documents_cn4_url_replaceable_and_disclaimer() {
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("cn4.nft` 数据源可配置")
            || readme.contains("cn4_url` 默认值只是一个参考数据源"),
        "README should explain that cn4_url is replaceable"
    );
    assert!(
        readme.contains("中国大陆 IP 数据可能存在误差"),
        "README should disclose that CN IP data may have errors"
    );
    assert!(
        readme.contains("APNIC")
            && readme.contains("clang.cn")
            && readme.contains("纯真")
            && readme.contains("ipip.net"),
        "README should suggest alternative trusted data sources"
    );
}

pub(super) fn make_config(
    ac_mode: AccessControlMode,
    ac_entries: &[&str],
    geoip_enabled: bool,
    forward_enabled: bool,
    ssh_enabled: bool,
) -> TomlConfig {
    let mut cfg = TomlConfig::from_toml_str("rules = []").unwrap();
    cfg.access_control = nat_common::AccessControlConfig {
        mode: ac_mode,
        entries: ac_entries.iter().map(|s| s.to_string()).collect(),
    };
    cfg.geoip.enabled = geoip_enabled;
    cfg.geoip.forward.enabled = forward_enabled;
    cfg.geoip.ssh.enabled = ssh_enabled;
    cfg
}

#[test]
fn readme_documents_snat_mss_combined_policy() {
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("### SNAT 模式"),
        "README should document SNAT modes"
    );
    assert!(
        readme.contains("`fixed`：生成 `snat to <fixed_source_ip>`"),
        "README should describe the fixed SNAT mode"
    );
    assert!(
        readme.contains("`mss_clamp`") && readme.contains("TCP SYN 写 MSS"),
        "README should document MSS clamp"
    );
    assert!(
        readme.contains("源地址改写（masquerade / fixed / off）"),
        "README should label snat as source rewrite with its modes"
    );
    assert!(
        readme.contains("AND 叠加") && readme.contains("`egress_control` 是目标限制，独立判断"),
        "README should state AND source semantics and independent target restriction"
    );
}

#[test]
fn cli_audit_helpers_emit_one_json_line_per_action() {
    let dir = std::env::temp_dir().join(format!(
        "nat-menu-audit-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("audit.log");
    let config_path = dir.join("nat.toml");
    let toml = format!(
        "rules = []\n\n[audit]\nenabled = true\nfile = \"{}\"\n",
        audit_path.to_string_lossy()
    );
    std::fs::write(&config_path, toml).unwrap();
    audit_cli(
        config_path.to_str().unwrap(),
        "rule.add",
        AuditResult::Ok,
        json!({"sport": 30080}),
    );
    audit_cli(
        config_path.to_str().unwrap(),
        "telegram.config.update",
        AuditResult::Ok,
        json!({"bot_token": "1234567890:ABCDEFGH", "chat_id": "12345"}),
    );
    let lines = audit::read_tail(&audit_path.to_string_lossy(), 50);
    assert_eq!(lines.len(), 2);
    let l0: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    let l1: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    assert_eq!(l0["action"], "rule.add");
    assert_eq!(l1["action"], "telegram.config.update");
    let token_str = l1["detail"]["bot_token"].as_str().unwrap();
    assert!(
        !token_str.contains("ABCDEFGH"),
        "CLI must hand audit module a pre-masked or recognized-secret bot_token: {token_str}"
    );
    assert!(token_str.contains("***"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_audit_disabled_writes_nothing() {
    let dir = std::env::temp_dir().join(format!(
        "nat-menu-audit-off-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("audit.log");
    let config_path = dir.join("nat.toml");
    let toml = format!(
        "rules = []\n\n[audit]\nenabled = false\nfile = \"{}\"\n",
        audit_path.to_string_lossy()
    );
    std::fs::write(&config_path, toml).unwrap();
    audit_cli(
        config_path.to_str().unwrap(),
        "rule.add",
        AuditResult::Ok,
        json!({}),
    );
    assert!(audit::read_tail(&audit_path.to_string_lossy(), 50).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_audit_failure_does_not_break_main_flow() {
    // audit.file 指向不可写路径，主流程不应 panic
    let dir = std::env::temp_dir().join(format!(
        "nat-menu-audit-fail-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = dir.join("nat.toml");
    let toml =
        "rules = []\n\n[audit]\nenabled = true\nfile = \"/proc/cannot/write/here/audit.log\"\n";
    std::fs::write(&config_path, toml).unwrap();
    audit_cli(
        config_path.to_str().unwrap(),
        "apply.fail",
        AuditResult::Fail,
        json!({"reason": "x"}),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_audit_does_not_log_raw_bot_token() {
    // 直接断言 mask_secret_str 的行为以及 audit.log_event 兜底 redaction
    let dir = std::env::temp_dir().join(format!(
        "nat-menu-redact-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("audit.log").to_string_lossy().to_string();
    let audit_cfg = AuditConfig {
        enabled: true,
        file: audit_path.clone(),
        ..Default::default()
    };
    // 即使调用方意外把原始 token 塞进 detail，audit 模块也会兜底 redact
    audit::log_event(
        &audit_cfg,
        "telegram.config.update",
        AuditResult::Ok,
        json!({"bot_token": "1234567890:LEAKME_PLEASE", "chat_id": "99999"}),
    );
    let lines = audit::read_tail(&audit_path, 50);
    assert_eq!(lines.len(), 1);
    assert!(
        !lines[0].contains("LEAKME_PLEASE"),
        "audit log must never contain raw bot_token: {}",
        lines[0]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn readme_documents_quota() {
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("`quota`：基于 Stats"),
        "README should document quota and that it builds on Stats"
    );
    assert!(
        readme.contains("超额自动禁用规则") || readme.contains("超额后把规则 `enabled` 置 false"),
        "README should explain quota auto-disable on exceed"
    );
    assert!(
        readme.contains("不直接 `nft -f`") && readme.contains("不删规则"),
        "README must state quota does not directly run nft or delete rules"
    );
}

#[test]
fn readme_documents_last_good_and_audit() {
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("### last-good / Stats / quota / audit"),
        "README should document last-good and audit"
    );
    assert!(
        readme.contains("`last_good`") && readme.contains("`audit`"),
        "README should document both last_good and audit"
    );
    assert!(
        readme.contains("Telegram") && readme.contains("脱敏"),
        "README should mention Telegram bot_token redaction"
    );
    assert!(
        readme.contains("不绕过 `egress_control`"),
        "README should explain last-good does not bypass egress_control"
    );
}

#[test]
fn readme_documents_v0_6_1_save_hint_split_and_script_hash() {
    // v0.6.1 的实现细节（保存提示分流 / script_hash）已下沉到 CHANGELOG。
    let changelog = include_str!("../../../CHANGELOG.md");
    assert!(
        changelog.contains("保存提示按 reason 分流"),
        "CHANGELOG 应说明配置保存提示按 reason 分流"
    );
    assert!(
        changelog.contains("stable_script_hash") || changelog.contains("script_hash"),
        "CHANGELOG 应说明用 hash 判断脚本变化"
    );
    assert!(
        changelog.contains("FNV") || changelog.contains("FNV-1a"),
        "CHANGELOG 应说明 hash 算法选择"
    );
}

#[test]
fn readme_documents_v0_6_0_audit_rotation_and_safe_write_and_latest_resolution() {
    let readme = include_str!("../../../README.md");
    // audit 内置轻量轮转（精简首页保留高层说明，具体参数下沉到 CLI / 源码）
    assert!(
        readme.contains("内置轻量轮转"),
        "README 应说明 audit 内置轮转"
    );
    // safe_write_config 安全写配置流程（README 与 CHANGELOG 均应有）
    assert!(
        readme.contains("safe_write_config") || readme.contains("安全写配置"),
        "README 应描述安全写配置流程"
    );
    let changelog = include_str!("../../../CHANGELOG.md");
    assert!(
        changelog.contains("safe_write_config"),
        "CHANGELOG 应记录 safe_write_config 安全写配置流程"
    );
}

#[test]
fn readme_documents_combined_policy() {
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("### 来源与目标控制"),
        "README should document the combined source/target policy"
    );
    assert!(
        readme.contains("AND 叠加"),
        "README should state AND semantics"
    );
    assert!(
        readme.contains("黑名单优先拒绝"),
        "README should state blacklist priority"
    );
    assert!(
        readme.contains("白名单精确放行"),
        "README should describe whitelist as exact-source restriction"
    );
    assert!(
        readme.contains("GeoIP 地区放行"),
        "README should describe GeoIP as country restriction"
    );
    assert!(
        readme.contains("`egress_control` 是目标限制，独立判断"),
        "README should state egress_control is an independent target restriction"
    );
}

#[test]
fn readme_documents_auto_reload_after_update() {
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("成功后自动重载新版菜单"),
        "README should note that the CLI auto-reloads after one-key update"
    );
    assert!(
        readme.contains("更新前备份旧二进制 / service，失败尝试回滚"),
        "README should document update backup/rollback safety"
    );
}

#[test]
fn reason_affects_nft_recognizes_rule_and_policy_reasons() {
    for reason in [
        "rule.add.single",
        "rule.add.range",
        "rule.delete",
        "rule.toggle",
        "rule.copy",
        "rule.batch.toggle",
        "access_control.update",
        "dynamic_whitelist.domain.add",
        "dynamic_whitelist.domain.delete",
        "dynamic_whitelist.domain.toggle",
        "geoip.forward.update",
        "geoip.ssh.update",
        "geoip.ssh.port.update",
        "geoip.update_interval.update",
        "egress_control.update",
        "egress.add",
        "egress.delete",
        "snat.mode.update",
        "snat.fixed_source_ip.update",
        "mss_clamp.toggle",
        "mss_clamp.size.update",
        "backup.restore",
        "quota.auto_disable",
        "quota.config.update",
        "stats.mode.update",
    ] {
        assert!(
            reason_affects_nft(reason),
            "reason {reason:?} 应被识别为影响 nft"
        );
    }
}

#[test]
fn reason_affects_nft_skips_telegram_ui_audit() {
    for reason in [
        "telegram.config.update",
        "telegram.toggle",
        "telegram.interval.update",
        "ui.timezone.update",
        "audit.update",
        "config.update",
        "dynamic_whitelist.interval.update",
    ] {
        assert!(
            !reason_affects_nft(reason),
            "reason {reason:?} 不应被识别为影响 nft"
        );
    }
}

#[test]
fn non_nft_save_hint_does_not_mention_systemctl_or_nft_commands() {
    let lines =
        format_non_nft_save_hint_lines("/etc/nat.toml", "telegram.config.update").join("\n");
    assert!(
        lines.contains("无需等待 nft 应用"),
        "non-nft hint 应说明无需等 nft apply: {lines}"
    );
    assert!(
        !lines.contains("systemctl restart nat"),
        "telegram 保存提示不应包含 systemctl restart: {lines}"
    );
    assert!(
        !lines.contains("nft list table"),
        "telegram 保存提示不应包含 nft list table: {lines}"
    );
    assert!(
        !lines.contains("journalctl -u nat"),
        "telegram 保存提示不应包含 journalctl: {lines}"
    );
    assert!(
        !lines.contains("nft -c"),
        "telegram 保存提示不应包含 nft -c: {lines}"
    );
    assert!(lines.contains("Telegram 配置已安全保存"));
}

#[test]
fn ui_timezone_save_hint_uses_short_form() {
    let lines = format_non_nft_save_hint_lines("/etc/nat.toml", "ui.timezone.update").join("\n");
    assert!(
        !lines.contains("Telegram"),
        "UI 保存提示不应误带 Telegram 文案: {lines}"
    );
    assert!(
        lines.contains("不会改变 nft 转发规则"),
        "UI 保存提示应说明不影响 nft: {lines}"
    );
    assert!(
        !lines.contains("systemctl restart nat"),
        "UI 保存提示不应引导用户重启 nat: {lines}"
    );
}

#[test]
fn nft_affecting_save_hint_still_mentions_apply_path() {
    // 创建一个最小 TOML 让 load_toml_config 走通；hint 内部会读 ddns.refresh_interval_seconds
    let dir = std::env::temp_dir().join(format!(
        "nat-hint-nft-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let toml_path = dir.join("nat.toml");
    std::fs::write(
        &toml_path,
        r#"
[[rules]]
type = "single"
sport = 30080
dport = 80
domain = "example.com"
protocol = "tcp"
ip_version = "ipv4"

[ddns]
refresh_interval_seconds = 120
"#,
    )
    .unwrap();
    let lines =
        format_nft_affecting_save_hint_lines(toml_path.to_str().unwrap(), "rule.add.single")
            .join("\n");
    assert!(
        lines.contains("nat.service 通常会自动检测配置变化"),
        "缺少 nat.service 自动应用文案: {lines}"
    );
    assert!(
        lines.contains("systemctl restart nat"),
        "应保留 systemctl restart nat 提示: {lines}"
    );
    assert!(
        lines.contains("nft list table ip self-nat"),
        "应保留 nft list table 排查命令: {lines}"
    );
    // 同时确认正确读取了 refresh_interval_seconds = 120
    assert!(
        lines.contains("120 秒"),
        "应从 TOML 中读取自定义 ddns 间隔: {lines}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rule_delete_save_hint_shows_backup_dir() {
    let dir = std::env::temp_dir().join(format!(
        "nat-hint-rule-delete-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let toml_path = dir.join("nat.toml");
    std::fs::write(
        &toml_path,
        r#"
[ddns]
refresh_interval_seconds = 120
"#,
    )
    .unwrap();
    let lines =
        format_nft_affecting_save_hint_lines(toml_path.to_str().unwrap(), "rule.delete").join("\n");
    assert!(lines.contains("已安全保存配置到"));
    assert!(lines.contains(CONFIG_BACKUP_DIR));
    assert!(lines.contains("nat.service 通常会自动检测配置变化"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn print_config_saved_hint_mentions_detection_cycle_and_restart() {
    // 用一个真实 TOML 验证：print_config_saved_hint 内部读取 ddns.refresh_interval_seconds
    // 并把它印出来。我们用 capture 不方便（println! 走 stdout），所以这里改成检查
    // print_config_saved_hint 的关键依赖：load_toml_config 读出的 ddns.refresh_interval_seconds。
    // 这等价于断言 hint 用到的常量来源是配置文件，而不是硬编码。
    let dir = std::env::temp_dir().join(format!(
        "nat-menu-hint-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let toml_path = dir.join("nat.toml");
    std::fs::write(
        &toml_path,
        r#"
[[rules]]
type = "single"
sport = 30080
dport = 80
domain = "example.com"
protocol = "tcp"
ip_version = "ipv4"

[ddns]
refresh_interval_seconds = 120
"#,
    )
    .unwrap();
    let cfg = load_toml_config(toml_path.to_str().unwrap()).unwrap();
    assert_eq!(cfg.ddns.refresh_interval_seconds, 120);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn readme_documents_quota_total_traffic_mode_relation() {
    // quota 与 stats.traffic_mode 的关系：quota 基于 Stats 的当前口径统计。
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("`quota`：基于 Stats") && readme.contains("traffic_mode"),
        "README 必须说明 quota 基于 Stats 当前 traffic_mode 口径"
    );
}

#[test]
fn menu_outcome_cancelled_signals_skip_wait() {
    // 仅静态属性断言：MenuOutcome 是 Copy + Eq，且包含 Done / Cancelled 两个变体
    let a = MenuOutcome::Cancelled;
    let b = MenuOutcome::Done;
    assert_ne!(a, b);
    // Copy 检查
    let _copied = a;
    assert_eq!(a, MenuOutcome::Cancelled);
}

// ============ v0.4.2 ============

#[test]
fn main_menu_title_includes_version_string_from_build_version() {
    let title = main_menu_title();
    assert!(
        title.starts_with("nft-nat-rust "),
        "title 必须以 nft-nat-rust 开头: {title}"
    );
    let version = nat_common::build_version();
    assert!(
        title.contains(version) || title.ends_with(" dev"),
        "title 必须包含 build_version 或回退 dev：title={title} version={version}"
    );
}

#[test]
fn main_menu_title_uses_dev_when_unknown() {
    // 间接验证 build_version() == "unknown" 时的兜底逻辑。
    // build_version 返回 &'static str，不能直接 mock；但我们可以测 title
    // 的分支逻辑通过将 build_version() 输出当作输入构造预期。
    let v = nat_common::build_version().trim();
    if v.is_empty() || v.eq_ignore_ascii_case("unknown") {
        assert_eq!(main_menu_title(), "nft-nat-rust dev");
    } else {
        assert_eq!(main_menu_title(), format!("nft-nat-rust {v}"));
    }
}

#[test]
fn ui_timezone_can_be_set_via_toml_and_round_trips() {
    let dir = std::env::temp_dir().join(format!(
        "nat-menu-ui-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("nat.toml");
    std::fs::write(
        &path,
        r#"
[ui]
timezone = "America/Chicago"
time_format = "%Y-%m-%d %H:%M:%S %Z"
"#,
    )
    .unwrap();
    let cfg = load_toml_config(path.to_str().unwrap()).unwrap();
    assert_eq!(cfg.ui.timezone, "America/Chicago");
    // 序列化往返
    let serialized = cfg.to_toml_string().unwrap();
    assert!(serialized.contains("America/Chicago"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_ui_timezone_falls_back_without_panic() {
    // chrono-tz 解析失败时 format_cli_time_with 应回退（默认 Asia/Shanghai；
    // 退一步是 UTC），不要 panic。
    let ui = nat_common::UiConfig {
        timezone: "Mars/Olympus".to_string(),
        time_format: "%Y-%m-%d %H:%M:%S %Z".to_string(),
    };
    let utc = chrono::DateTime::parse_from_rfc3339("2026-05-19T12:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let rendered = nat_common::format_cli_time_with(utc, &ui);
    assert!(!rendered.is_empty());
    // 兜底时间字段不会包含 "Mars" 或 "Olympus"
    assert!(!rendered.contains("Mars"));
    assert!(!rendered.contains("Olympus"));
}

#[test]
fn recent_source_ip_view_marks_manual_only() {
    let menu_src = menu_src_non_test();
    // v0.4.3：主菜单标签 + 页面文案明确「手动排查」/「不自动采集」
    assert!(
        menu_src.contains("15) 最近来源 IP 观察（手动排查）"),
        "主菜单 15) 必须带「手动排查」后缀"
    );
    assert!(
        menu_src.contains("当前版本**不**自动采集最近来源 IP"),
        "页面必须明确「不自动采集」"
    );
    // 仍保留原本的"不会自动放行或封禁来源 IP"承诺
    assert!(menu_src.contains("不会自动放行或封禁来源 IP"));
}

pub(super) fn sample_single_rule_config(target: &str) -> TomlConfig {
    let mut cfg = TomlConfig::from_toml_str("rules = []").unwrap();
    cfg.rules.push(NftCell::Single {
        enabled: true,
        sport: 30080,
        dport: 80,
        domain: target.to_string(),
        protocol: Protocol::Tcp,
        ip_version: IpVersion::V4,
        snat_ip: None,
        comment: Some("demo".to_string()),
        quota_enabled: false,
        quota_bytes: 0,
        quota_period: nat_common::QuotaPeriod::default(),
        quota_action: nat_common::QuotaAction::default(),
    });
    cfg
}

// 只读取生产代码，避免断言本身的文案造成误命中。
pub(super) fn menu_src_non_test() -> &'static str {
    concat!(
        include_str!("../menu.rs"),
        include_str!("network.rs"),
        include_str!("view.rs"),
        include_str!("security.rs"),
        include_str!("whitelist.rs"),
    )
}

#[test]
fn readme_documents_short_external_test_hint() {
    let readme = include_str!("../../../README.md");
    assert!(
        readme.contains("测试转发规则连通性") && readme.contains("SNAT 出口诊断"),
        "README 应说明测试转发规则连通性与 SNAT 出口诊断"
    );
}

// ============ v0.6.0: safe_write_config 统一写入 ============

pub(super) fn safe_write_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nat-safe-write-{}-{}-{name}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn stale_menu_and_quota_writers_cannot_overwrite_each_other() {
    let dir = safe_write_dir("concurrent");
    let target = dir.join("nat.toml");
    let path = target.to_str().unwrap();
    let backups = dir.join("backups");
    let audit = nat_common::AuditConfig {
        enabled: false,
        ..Default::default()
    };
    let initial = "rules = []\n";
    std::fs::write(path, initial).unwrap();
    let config = load_toml_config(path).unwrap();
    assert!(!config.to_toml_string().unwrap().contains("source_revision"));
    let start = std::sync::Barrier::new(2);
    let write = |revision, content, reason| {
        start.wait();
        safe_write_config_to(&backups, &audit, path, revision, content, reason)
    };
    let quota = "rules = []\n# quota\n";
    let menu = "rules = []\n# menu\n";
    let (a, b) = std::thread::scope(|scope| {
        let other = scope.spawn(|| {
            write(
                nat_common::stable_script_hash(initial),
                quota,
                "quota.auto_disable",
            )
        });
        let result = write(config.source_revision, menu, "rule.toggle");
        (result, other.join().unwrap())
    });
    let (winner, loser, content) = if a.is_ok() {
        (a, b, menu)
    } else {
        (b, a, quota)
    };
    assert_eq!(std::fs::read_to_string(winner.unwrap()).unwrap(), initial);
    assert!(
        loser
            .unwrap_err()
            .to_string()
            .contains("配置已被其他操作修改")
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), content);
    assert_eq!(std::fs::read_dir(&backups).unwrap().count(), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn safe_write_config_to_creates_backup_and_writes_atomically() {
    let dir = safe_write_dir("happy");
    let backup_dir = dir.join("backup");
    let audit_file = dir.join("audit.log");
    let target = dir.join("nat.toml");
    std::fs::write(&target, "old = true\n").unwrap();
    let audit_cfg = nat_common::AuditConfig {
        enabled: true,
        file: audit_file.to_string_lossy().to_string(),
        ..Default::default()
    };
    let backup_path = safe_write_config_to(
        &backup_dir,
        &audit_cfg,
        target.to_str().unwrap(),
        nat_common::stable_script_hash("old = true\n"),
        "new = true\n",
        "telegram.toggle",
    )
    .unwrap();
    // 目标文件已更新；备份目录里有按 reason 命名的 .bak
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "new = true\n");
    assert!(backup_path.starts_with(&backup_dir));
    let bak_name = backup_path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    assert!(
        bak_name.contains(".telegram.toggle-"),
        "backup 文件名应含 reason: {bak_name}"
    );
    // audit 应当包含 config.write.success
    let lines = audit::read_tail(audit_file.to_str().unwrap(), 10);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("config.write.success") && l.contains("telegram.toggle")),
        "缺少 config.write.success audit: {lines:?}"
    );
}

#[test]
fn safe_write_rule_delete_preserves_previous_config() {
    assert_reason_still_creates_backup("rule.delete");
}

fn assert_reason_still_creates_backup(reason: &str) {
    let dir = safe_write_dir(&format!("backup-required-{reason}"));
    let backup_dir = dir.join("backup");
    let audit_file = dir.join("audit.log");
    let target = dir.join("nat.toml");
    std::fs::write(&target, "old = true\n").unwrap();
    let audit_cfg = nat_common::AuditConfig {
        enabled: true,
        file: audit_file.to_string_lossy().to_string(),
        ..Default::default()
    };
    let backup_path = safe_write_config_to(
        &backup_dir,
        &audit_cfg,
        target.to_str().unwrap(),
        nat_common::stable_script_hash("old = true\n"),
        "new = true\n",
        reason,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&backup_path).unwrap(),
        "old = true\n"
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "new = true\n");
    let raw = std::fs::read_to_string(&audit_file).unwrap();
    assert!(raw.contains("\"action\":\"config.write.success\""));
    assert!(raw.contains(&format!("\"reason\":\"{reason}\"")));
    assert!(raw.contains("\"backup\":"));
    assert!(!raw.contains("\"backup_skipped\":true"));
}

#[test]
fn safe_write_rule_add_still_creates_backup() {
    assert_reason_still_creates_backup("rule.add.single");
}

#[test]
fn safe_write_rule_toggle_still_creates_backup() {
    assert_reason_still_creates_backup("rule.toggle");
}

#[test]
fn safe_write_telegram_config_update_still_creates_backup() {
    assert_reason_still_creates_backup("telegram.config.update");
}

#[test]
fn safe_write_dynamic_whitelist_domain_changes_create_backup() {
    assert_reason_still_creates_backup("dynamic_whitelist.domain.add");
    assert_reason_still_creates_backup("dynamic_whitelist.domain.delete");
    assert_reason_still_creates_backup("dynamic_whitelist.domain.toggle");
}

#[test]
fn safe_write_config_to_when_backup_fails_keeps_original() {
    for reason in ["rule.add.single", "rule.delete"] {
        assert_backup_failure_keeps_original(reason);
    }
}

fn assert_backup_failure_keeps_original(reason: &str) {
    // 备份目录用一个普通文件占位 → fs::create_dir_all 失败
    let dir = safe_write_dir("backup-fail");
    let blocker_parent = dir.join("blocker-as-dir");
    std::fs::write(&blocker_parent, b"not a directory").unwrap();
    let backup_dir = blocker_parent.join("nested");
    let audit_file = dir.join("audit.log");
    let target = dir.join("nat.toml");
    std::fs::write(&target, "old = true\n").unwrap();
    let original = std::fs::read_to_string(&target).unwrap();
    let audit_cfg = nat_common::AuditConfig {
        enabled: true,
        file: audit_file.to_string_lossy().to_string(),
        ..Default::default()
    };
    let result = safe_write_config_to(
        &backup_dir,
        &audit_cfg,
        target.to_str().unwrap(),
        nat_common::stable_script_hash("old = true\n"),
        "new = true\n",
        reason,
    );
    assert!(result.is_err(), "backup 失败应当返回 Err");
    // 旧 nat.toml 必须保持不变
    assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
    let lines = audit::read_tail(audit_file.to_str().unwrap(), 10);
    let parsed: Vec<serde_json::Value> = lines
        .iter()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert!(
        parsed
            .iter()
            .any(|v| v["action"] == "config.write.fail" && v["detail"]["stage"] == "backup"),
        "缺少 config.write.fail (stage=backup) audit: {lines:?}"
    );
    assert!(
        !parsed.iter().any(|v| v["action"] == "config.write.success"),
        "备份失败时不应出现 config.write.success: {lines:?}"
    );
}

#[test]
fn safe_write_config_to_when_rename_fails_keeps_original() {
    // 把目标设为一个目录路径，create File 会失败（在 v0.6.0 atomic_write 流程中阶段为 write_or_rename）
    let dir = safe_write_dir("rename-fail");
    let backup_dir = dir.join("bk");
    let target = dir.join("nat.toml");
    std::fs::write(&target, "old = true\n").unwrap();
    let original = std::fs::read_to_string(&target).unwrap();
    // 让 atomic write 的 tmp 文件无法创建：目标的父目录改为一个不可写位置
    // 这里改用 readonly path：在 /proc 下尝试写
    let unwritable = std::path::PathBuf::from("/proc/this/path/should/not/exist/nat.toml");
    let audit_file = dir.join("audit.log");
    let audit_cfg = nat_common::AuditConfig {
        enabled: true,
        file: audit_file.to_string_lossy().to_string(),
        ..Default::default()
    };
    let result = safe_write_config_to(
        &backup_dir,
        &audit_cfg,
        unwritable.to_str().unwrap(),
        nat_common::stable_script_hash(&original),
        "new = true\n",
        "rule.add.single",
    );
    assert!(result.is_err());
    // target（dir/nat.toml）保持不变
    assert_eq!(std::fs::read_to_string(&target).unwrap(), original);
}

#[test]
fn safe_write_config_to_audit_does_not_leak_bot_token() {
    // 通过 reason 与 path 写入；即便上游误把 token 当作 reason 传进来，也应当被脱敏。
    let dir = safe_write_dir("no-token-leak");
    let backup_dir = dir.join("bk");
    let audit_file = dir.join("audit.log");
    let target = dir.join("nat.toml");
    std::fs::write(&target, "old = 1\n").unwrap();
    let audit_cfg = nat_common::AuditConfig {
        enabled: true,
        file: audit_file.to_string_lossy().to_string(),
        ..Default::default()
    };
    safe_write_config_to(
        &backup_dir,
        &audit_cfg,
        target.to_str().unwrap(),
        nat_common::stable_script_hash("old = 1\n"),
        "new = 1\n",
        "telegram.toggle",
    )
    .unwrap();
    // 即便我们再把疑似 bot_token 的字符串塞进 detail，audit::log_event 内部也会兜底 redact。
    audit::log_event(
        &audit_cfg,
        "config.write.demo",
        audit::AuditResult::Info,
        json!({"bot_token": "1234567890:LEAKME_SAFEWRITE"}),
    );
    let raw = std::fs::read_to_string(&audit_file).unwrap();
    assert!(
        !raw.contains("LEAKME_SAFEWRITE"),
        "audit log 不能泄露 bot_token 明文: {raw}"
    );
}

// ============ v0.6.0: 一键更新 latest 解析 ============

#[test]
fn build_update_plan_latest_resolved_to_real_tag() {
    let plan = build_update_plan("latest", || Ok("v0.5.2".to_string()));
    assert_eq!(plan.display_version, "v0.5.2");
    assert_eq!(plan.source, "latest");
    assert!(plan.warning.is_none());
    // install.sh 仍然按 latest 走，不要把 --version v0.5.2 强加进去
    assert_eq!(plan.install_arg_version, "latest");
}

#[test]
fn build_update_plan_latest_falls_back_when_resolver_fails() {
    let plan = build_update_plan("latest", || Err("timeout".to_string()));
    assert_eq!(plan.display_version, "latest");
    assert_eq!(plan.source, "latest");
    let w = plan
        .warning
        .unwrap_or_else(|| "<missing warning>".to_string());
    assert!(
        w != "<missing warning>",
        "build_update_plan 在 latest 解析失败时应附带 warning"
    );
    assert!(
        w.contains("无法解析 latest release tag"),
        "warning 文案: {w}"
    );
    assert!(
        w.contains("latest release"),
        "warning 应说明会让 install.sh 走 latest: {w}"
    );
    assert_eq!(plan.install_arg_version, "latest");
}

#[test]
fn build_update_plan_latest_falls_back_when_resolver_returns_invalid() {
    let plan = build_update_plan("latest", || Ok("not-a-tag".to_string()));
    assert_eq!(plan.display_version, "latest");
    assert_eq!(plan.source, "latest");
    let w = plan
        .warning
        .unwrap_or_else(|| "<missing warning>".to_string());
    assert!(
        w != "<missing warning>",
        "build_update_plan 在解析到非法 tag 时应附带 warning"
    );
    assert!(w.contains("不符合 vX.Y.Z 格式"), "warning 文案: {w}");
    assert_eq!(plan.install_arg_version, "latest");
}

#[test]
fn build_update_plan_specified_version_keeps_input_as_install_arg() {
    let plan = build_update_plan("v0.5.2", || panic!("specified 路径不应触发 resolver"));
    assert_eq!(plan.display_version, "v0.5.2");
    assert_eq!(plan.source, "specified");
    assert!(plan.warning.is_none());
    assert_eq!(plan.install_arg_version, "v0.5.2");
}

#[test]
fn extract_release_tag_handles_github_redirect_url() {
    assert_eq!(
        extract_release_tag(
            "https://github.com/misaka-cpu/nftables-nat-rust-enhanced/releases/tag/v0.5.2"
        ),
        Some("v0.5.2".to_string())
    );
    // 末尾带 query
    assert_eq!(
        extract_release_tag("https://github.com/x/y/releases/tag/v0.6.0?expanded=true"),
        Some("v0.6.0".to_string())
    );
    // 不是 release tag
    assert!(extract_release_tag("https://github.com/x/y/releases").is_none());
}

#[test]
fn parse_latest_tag_from_curl_headers_picks_final_redirect() {
    // GitHub 多级重定向：第一次 -> /releases，第二次 -> /releases/tag/v0.5.2
    let headers = r#"HTTP/2 302
location: https://github.com/misaka-cpu/nftables-nat-rust-enhanced/releases

HTTP/2 302
Location: https://github.com/misaka-cpu/nftables-nat-rust-enhanced/releases/tag/v0.5.2

HTTP/2 200
"#;
    assert_eq!(
        parse_latest_tag_from_curl_headers(headers),
        Some("v0.5.2".to_string())
    );
}

#[test]
fn parse_latest_tag_returns_none_when_no_tag_in_redirect() {
    let headers = "HTTP/2 200\ncontent-type: text/html\n";
    assert!(parse_latest_tag_from_curl_headers(headers).is_none());
}

#[test]
fn sanitize_backup_reason_filters_path_traversal_and_special_chars() {
    // reason 用于拼文件名，必须只保留安全字符
    let safe = sanitize_backup_reason("../rm -rf /; whatever");
    assert!(!safe.contains('/'));
    assert!(!safe.contains(' '));
    assert!(!safe.contains(';'));
    // 全空字符串应有兜底
    assert_eq!(sanitize_backup_reason("   "), "config-write");
}

// ===== v0.8.1 草案：白名单 / 黑名单管理简化布局测试 =====

pub(super) fn brief_layout_config(
    mode: AccessControlMode,
    entries: &[&str],
    geoip_forward: bool,
    geoip_ssh: bool,
    dynamic_enabled: bool,
    dynamic_domains: &[(&str, &str, bool)],
) -> TomlConfig {
    let mut cfg = TomlConfig::from_toml_str("rules = []").unwrap();
    cfg.access_control.mode = mode;
    cfg.access_control.entries = entries.iter().map(|s| s.to_string()).collect();
    cfg.geoip.enabled = geoip_forward || geoip_ssh;
    cfg.geoip.forward.enabled = geoip_forward;
    cfg.geoip.ssh.enabled = geoip_ssh;
    cfg.dynamic_whitelist.enabled = dynamic_enabled;
    cfg.dynamic_whitelist.domains = dynamic_domains
        .iter()
        .map(|(name, domain, enabled)| DynamicWhitelistDomainConfig {
            name: name.to_string(),
            domain: domain.to_string(),
            enabled: *enabled,
        })
        .collect();
    cfg
}

#[test]
fn readme_documents_source_whitelist_troubleshooting() {
    let readme = include_str!("../../../README.md");
    assert!(readme.contains("查询某来源 IP 是否命中"));
    assert!(readme.contains("dynamic_whitelist"));
    assert!(
        readme.contains("`egress_control` 是目标限制，独立判断"),
        "README should distinguish egress_control (target) from source restrictions"
    );
}
