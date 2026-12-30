use super::super::reason_affects_nft;
use super::super::tests::{menu_src_non_test, sample_single_rule_config};
use super::*;

#[test]
fn validate_fixed_source_ip_accepts_ipv4() {
    assert!(validate_fixed_source_ip("10.100.0.10").is_ok());
}

#[test]
fn validate_fixed_source_ip_rejects_empty_and_ipv6_and_invalid() {
    assert!(validate_fixed_source_ip("").is_err());
    assert!(validate_fixed_source_ip("2001:db8::1").is_err());
    assert!(validate_fixed_source_ip("not-an-ip").is_err());
}

#[test]
fn parse_mss_size_accepts_boundary_values() {
    assert_eq!(parse_mss_size("536").unwrap(), 536);
    assert_eq!(parse_mss_size("1460").unwrap(), 1460);
    assert_eq!(parse_mss_size(" 1452 ").unwrap(), 1452);
}

#[test]
fn parse_mss_size_rejects_out_of_range_and_non_numeric() {
    assert!(parse_mss_size("535").is_err());
    assert!(parse_mss_size("1461").is_err());
    assert!(parse_mss_size("abc").is_err());
}

#[test]
fn last_good_status_includes_summary_lines() {
    let mut cfg = TomlConfig::from_toml_str("rules = []").unwrap();
    cfg.last_good = nat_common::LastGoodConfig {
        enabled: true,
        file: "/tmp/this-file-may-not-exist-for-test".to_string(),
        use_last_good_on_dns_failure: true,
    };
    let lines = format_last_good_status(&cfg).join("\n");
    assert!(lines.contains("last-good 状态缓存"));
    assert!(lines.contains("enabled: true"));
    assert!(lines.contains("use_last_good_on_dns_failure: true"));
    assert!(lines.contains("file: /tmp/this-file-may-not-exist-for-test"));
}

// ============ v0.4.1: 子菜单返回 / 时间 / NTP / 提示 / README 测试 ============

#[test]
fn last_good_status_uses_shanghai_24h_not_rfc3339() {
    use nat_common::last_good::{LastGoodRule, LastGoodState};
    let dir = std::env::temp_dir().join(format!(
        "nat-menu-time-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("last-good.json");
    let state = LastGoodState {
        last_success_at: Some(
            chrono::DateTime::parse_from_rfc3339("2026-05-19T12:02:58.213104971Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        ),
        rules: vec![LastGoodRule {
            rule_id: "r0".to_string(),
            rule_key: Some(
                "single|sport=30080|dport=443|protocol=tcp|ip_version=ipv4|target=example.com"
                    .to_string(),
            ),
            comment: Some("hk-out".to_string()),
            domain: "example.com".to_string(),
            last_good_ip: "1.2.3.4".to_string(),
            last_resolved_at: chrono::DateTime::parse_from_rfc3339("2026-05-19T17:30:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            egress_allowed: true,
            last_apply_status: "ok".to_string(),
        }],
        last_good_nft_hash: None,
        ..Default::default()
    };
    state.save(path.to_str().unwrap()).unwrap();

    let mut cfg = TomlConfig::from_toml_str("rules = []").unwrap();
    cfg.last_good = nat_common::LastGoodConfig {
        enabled: true,
        file: path.to_string_lossy().to_string(),
        use_last_good_on_dns_failure: true,
    };
    let blob = format_last_good_status(&cfg).join("\n");

    // 最近成功应用时间：UTC 12:02:58 → Shanghai 20:02:58
    assert!(
        blob.contains("最近成功应用时间: 2026-05-19 20:02:58 CST"),
        "missing Shanghai 24h time: {blob}"
    );
    // resolved_at：UTC 17:30 → Shanghai 次日 01:30
    assert!(
        blob.contains("resolved_at=2026-05-20 01:30:00 CST"),
        "resolved_at must use Shanghai 24h: {blob}"
    );
    // 没有 RFC3339 风格 T + 纳秒
    assert!(
        !blob.contains("T12:02:58"),
        "must not show RFC3339 T form: {blob}"
    );
    assert!(
        !blob.contains(".213104971"),
        "must not show nanoseconds: {blob}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_timedatectl_field_recognizes_systemd_output() {
    let sample = r#"
               Local time: Tue 2026-05-19 20:02:58 CST
           Universal time: Tue 2026-05-19 12:02:58 UTC
                 RTC time: Tue 2026-05-19 12:02:58
                Time zone: Asia/Shanghai (CST, +0800)
System clock synchronized: yes
              NTP service: active
          RTC in local TZ: no
"#;
    assert_eq!(
        parse_timedatectl_field(sample, "Time zone").as_deref(),
        Some("Asia/Shanghai (CST, +0800)")
    );
    assert_eq!(
        parse_timedatectl_field(sample, "System clock synchronized").as_deref(),
        Some("yes")
    );
    assert_eq!(
        parse_timedatectl_field(sample, "NTP service").as_deref(),
        Some("active")
    );
    assert_eq!(parse_timedatectl_field(sample, "Nonexistent Key"), None);
}

#[test]
fn parse_timedatectl_field_does_not_panic_on_empty_input() {
    assert_eq!(parse_timedatectl_field("", "Time zone"), None);
    assert_eq!(
        parse_timedatectl_field("garbage line\n", "System clock synchronized"),
        None
    );
}

#[test]
fn parse_timedatectl_field_recognizes_extra_keys() {
    let sample = "Time zone: America/Chicago (CDT, -0500)\nNTP service: inactive\nSystem clock synchronized: no\n";
    assert_eq!(
        parse_timedatectl_field(sample, "Time zone").as_deref(),
        Some("America/Chicago (CDT, -0500)")
    );
    assert_eq!(
        parse_timedatectl_field(sample, "System clock synchronized").as_deref(),
        Some("no")
    );
}

#[test]
fn last_good_status_uses_ui_timezone_when_configured() {
    use nat_common::last_good::{LastGoodRule, LastGoodState};
    let dir = std::env::temp_dir().join(format!(
        "nat-ui-tz-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("last-good.json");
    let state = LastGoodState {
        last_success_at: Some(
            chrono::DateTime::parse_from_rfc3339("2026-07-15T17:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        ),
        rules: vec![LastGoodRule {
            rule_id: "r0".to_string(),
            rule_key: Some(
                "single|sport=30080|dport=443|protocol=tcp|ip_version=ipv4|target=example.com"
                    .to_string(),
            ),
            comment: Some("hk-out".to_string()),
            domain: "example.com".to_string(),
            last_good_ip: "1.2.3.4".to_string(),
            last_resolved_at: chrono::DateTime::parse_from_rfc3339("2026-07-15T17:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            egress_allowed: true,
            last_apply_status: "ok".to_string(),
        }],
        last_good_nft_hash: None,
        ..Default::default()
    };
    state.save(path.to_str().unwrap()).unwrap();

    // 用 America/Chicago（夏季 CDT = UTC-5），17:00 UTC → 12:00 CDT
    let mut cfg = TomlConfig::from_toml_str("rules = []").unwrap();
    cfg.last_good = nat_common::LastGoodConfig {
        enabled: true,
        file: path.to_string_lossy().to_string(),
        use_last_good_on_dns_failure: true,
    };
    cfg.ui = nat_common::UiConfig {
        timezone: "America/Chicago".to_string(),
        time_format: "%Y-%m-%d %H:%M:%S %Z".to_string(),
    };
    let blob = format_last_good_status(&cfg).join("\n");
    assert!(
        blob.contains("2026-07-15 12:00:00"),
        "last-good 摘要应当按 [ui].timezone 渲染：{blob}"
    );
    assert!(
        !blob.contains("20:00:00 CST"),
        "不应再写死 Shanghai CST：{blob}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn last_good_status_default_ui_still_shanghai() {
    // 回归保护：[ui] 缺省时仍按 Asia/Shanghai 展示。
    use nat_common::last_good::{LastGoodRule, LastGoodState};
    let dir = std::env::temp_dir().join(format!(
        "nat-ui-default-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("last-good.json");
    let state = LastGoodState {
        last_success_at: Some(
            chrono::DateTime::parse_from_rfc3339("2026-05-19T12:02:58Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        ),
        rules: vec![LastGoodRule {
            rule_id: "r0".to_string(),
            rule_key: Some(
                "single|sport=30080|dport=443|protocol=tcp|ip_version=ipv4|target=example.com"
                    .to_string(),
            ),
            comment: None,
            domain: "example.com".to_string(),
            last_good_ip: "1.2.3.4".to_string(),
            last_resolved_at: chrono::DateTime::parse_from_rfc3339("2026-05-19T12:02:58Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            egress_allowed: true,
            last_apply_status: "ok".to_string(),
        }],
        last_good_nft_hash: None,
        ..Default::default()
    };
    state.save(path.to_str().unwrap()).unwrap();

    let mut cfg = TomlConfig::from_toml_str("rules = []").unwrap();
    cfg.last_good = nat_common::LastGoodConfig {
        enabled: true,
        file: path.to_string_lossy().to_string(),
        use_last_good_on_dns_failure: true,
    };
    // ui 走默认值
    let blob = format_last_good_status(&cfg).join("\n");
    assert!(
        blob.contains("2026-05-19 20:02:58 CST"),
        "默认 [ui] 仍按 Asia/Shanghai 渲染：{blob}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn advanced_network_menu_exposes_single_global_diagnostics_entry() {
    // v0.5.x 起：高级网络设置只暴露一个「7) 查看全局诊断状态」入口，
    // 不再同时显示分立的「组合策略详情 / last-good 状态缓存」两个重复入口。
    let src = menu_src_non_test();
    assert!(
        src.contains("7) 查看全局诊断状态"),
        "高级网络菜单应有「查看全局诊断状态」单一入口"
    );
    assert!(
        src.contains("8) 全局转发开关"),
        "高级网络菜单应暴露「全局转发开关」入口"
    );
    // 旧的并列项：编号 7 不应再绑到「组合策略详情」、编号 8 不应再绑到「last-good 状态缓存」
    assert!(
        !src.contains("7) 查看组合策略详情"),
        "高级网络菜单不应再单独列出「查看组合策略详情」"
    );
    assert!(
        !src.contains("8) 查看 last-good 状态缓存"),
        "高级网络菜单不应再单独列出「查看 last-good 状态缓存」"
    );
}

#[test]
fn global_diagnostics_renders_policy_and_last_good() {
    // 「查看当前转发规则 → d」与「高级网络设置 → 查看全局诊断状态」共用此聚合页：
    // 必须同时包含完整组合策略标题块和完整 last-good 标题块。
    let cfg = sample_single_rule_config("93.184.216.34");
    let blob = render_global_diagnostics_lines(&cfg).join("\n");
    assert!(
        blob.contains("组合策略 (access_control + GeoIP + egress + SNAT + MSS)"),
        "全局诊断状态应含完整组合策略详情:\n{blob}"
    );
    assert!(
        blob.contains("last-good 状态缓存"),
        "全局诊断状态应含完整 last-good 详情:\n{blob}"
    );
    assert!(
        blob.contains("SNAT") && blob.contains("MSS clamp"),
        "全局诊断状态应含 SNAT / MSS clamp 段落:\n{blob}"
    );
    assert!(
        blob.contains("use_last_good_on_dns_failure"),
        "全局诊断状态应展开 last-good 完整字段:\n{blob}"
    );
}

#[test]
fn global_enabled_update_reason_is_nft_affecting_and_audit_has_expected_detail() {
    assert!(reason_affects_nft("global.enabled.update"));
    let dir = std::env::temp_dir().join(format!(
        "nat-global-audit-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_file = dir.join("audit.log");
    let audit_cfg = AuditConfig {
        enabled: true,
        file: audit_file.to_string_lossy().to_string(),
        ..Default::default()
    };
    audit_global_enabled_update(&audit_cfg, true, false);
    let raw = std::fs::read_to_string(&audit_file).unwrap();
    assert!(raw.contains("\"action\":\"global.enabled.update\""));
    assert!(raw.contains("\"result\":\"ok\""));
    assert!(raw.contains("\"old_enabled\":true"));
    assert!(raw.contains("\"new_enabled\":false"));
    let _ = std::fs::remove_dir_all(dir);
}
