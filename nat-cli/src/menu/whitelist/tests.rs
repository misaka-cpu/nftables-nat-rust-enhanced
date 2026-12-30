use super::super::reason_affects_nft;
use super::super::tests::{brief_layout_config, make_config, menu_src_non_test};
use super::*;

#[test]
fn source_ddns_name_is_checked_before_domain_input() {
    for bad in ["", "office west", "home/office"] {
        assert!(parse_source_ddns_name(bad).is_err());
    }
    assert_eq!(parse_source_ddns_name("aly-sp_01").unwrap(), "aly-sp_01");
}

#[test]
fn source_ddns_duplicate_is_rejected_even_if_disabled() {
    let cfg = dynamic_whitelist_brief_config(
        AccessControlMode::Whitelist,
        true,
        &[("home", "home.example.com", false)],
        false,
    );
    assert!(parse_new_source_domain(&cfg, "home", "home.example.com").is_err());
    assert!(parse_new_source_domain(&cfg, "office", "home.example.com").is_ok());
    assert!(parse_new_source_domain(&cfg, "home", "other.example.com").is_ok());
}

#[test]
fn dynamic_whitelist_status_mentions_whitelist_requirement_and_stale_counts() {
    let mut cfg = make_config(AccessControlMode::Off, &[], false, false, false);
    cfg.dynamic_whitelist.enabled = true;
    cfg.dynamic_whitelist.domains = vec![DynamicWhitelistDomainConfig {
        name: "home".to_string(),
        domain: "home.example.com".to_string(),
        enabled: true,
    }];
    let state = DynamicWhitelistState {
        domains: vec![nat_common::dynamic_whitelist::DynamicWhitelistDomainState {
            name: "home".to_string(),
            domain: "home.example.com".to_string(),
            last_good_ips: vec!["203.0.113.10".to_string()],
            current_ips: vec!["203.0.113.10".to_string()],
            raw_ips: vec!["203.0.113.10".to_string()],
            effective_sources: vec!["203.0.113.10".to_string()],
            cidr_expand_ipv4: 32,
            resolved_at: Some("2026-05-28T00:00:00Z".to_string()),
            stale: true,
            error: Some("mock dns failure".to_string()),
            ipv4: true,
            ipv6: false,
        }],
    };
    let lines = format_dynamic_whitelist_status_lines(&cfg, &state).join("\n");
    assert!(lines.contains("enabled: true"));
    assert!(lines.contains("当前 raw IP 数量: 1"));
    assert!(lines.contains("当前 effective sources 数量: 1"));
    assert!(lines.contains("cidr_expand_ipv4: /32 精确 IP（默认）"));
    assert!(lines.contains("stale 数量: 1"));
    assert!(lines.contains("access_control 未启用 whitelist 模式"));
    assert!(lines.contains("不是目标 IP"));
}

#[test]
fn dynamic_whitelist_detail_shows_current_last_good_and_error() {
    let mut cfg = make_config(AccessControlMode::Whitelist, &[], false, false, false);
    cfg.dynamic_whitelist.enabled = true;
    cfg.dynamic_whitelist.domains = vec![DynamicWhitelistDomainConfig {
        name: "home".to_string(),
        domain: "home.example.com".to_string(),
        enabled: true,
    }];
    let state = DynamicWhitelistState {
        domains: vec![nat_common::dynamic_whitelist::DynamicWhitelistDomainState {
            name: "home".to_string(),
            domain: "home.example.com".to_string(),
            last_good_ips: vec!["203.0.113.10".to_string()],
            current_ips: vec!["203.0.113.10".to_string()],
            raw_ips: vec!["203.0.113.10".to_string()],
            effective_sources: vec!["203.0.113.10".to_string()],
            cidr_expand_ipv4: 32,
            resolved_at: Some("2026-05-28T00:00:00Z".to_string()),
            stale: true,
            error: Some("mock dns failure".to_string()),
            ipv4: true,
            ipv6: false,
        }],
    };
    let lines = format_dynamic_whitelist_detail_lines(&cfg, &state).join("\n");
    assert!(lines.contains("current_ips: 203.0.113.10"));
    assert!(lines.contains("last_good_ips: 203.0.113.10"));
    assert!(lines.contains("raw_ips: 203.0.113.10"));
    assert!(lines.contains("effective_sources: 203.0.113.10"));
    assert!(lines.contains("cidr_expand_ipv4: /32 精确 IP（默认）"));
    assert!(lines.contains("stale: true"));
    assert!(lines.contains("error: mock dns failure"));
}

// ===== v0.8.1 草案：动态 DDNS 来源白名单子菜单简化测试 =====

fn dynamic_whitelist_brief_config(
    mode: AccessControlMode,
    dynamic_enabled: bool,
    domains: &[(&str, &str, bool)],
    resolve_ipv6: bool,
) -> TomlConfig {
    let mut cfg = brief_layout_config(mode, &[], false, false, dynamic_enabled, domains);
    cfg.dynamic_whitelist.resolve_ipv6 = resolve_ipv6;
    cfg
}

#[test]
fn dynamic_whitelist_brief_shows_summary_without_full_combined_policy() {
    let cfg = dynamic_whitelist_brief_config(AccessControlMode::Off, false, &[], false);
    let state = DynamicWhitelistState::default();
    let lines = format_dynamic_whitelist_brief_lines(&cfg, &state).join("\n");
    assert!(lines.contains("状态："));
    assert!(lines.contains("enabled: false"));
    assert!(lines.contains("生效条件: access_control.mode = whitelist"));
    assert!(lines.contains("domains: 0"));
    assert!(lines.contains("raw IPs: 0"));
    assert!(lines.contains("effective sources: 0"));
    assert!(lines.contains("stale: 0"));
    assert!(lines.contains("refresh interval: 300s"));
    assert!(lines.contains("IPv4: enabled"));
    assert!(lines.contains("IPv6: disabled"));
    assert!(lines.contains("IPv4 CIDR 扩展: /32 精确 IP"));
    assert!(lines.contains("state: /var/lib/nftables-nat-rust/dynamic-whitelist-state.json"));
    // 默认状态（disabled，mode=off）：不触发任何情境化提示
    assert!(
        !lines.contains("提示：当前 access_control.mode"),
        "disabled 时不应触发 mode 提示: {lines}"
    );
    assert!(
        !lines.contains("提示：动态白名单已启用，但还没有配置 DDNS 域名"),
        "disabled 时不应触发 domains=0 提示: {lines}"
    );
    assert!(
        !lines.contains("警告：当前没有可用动态白名单 IP"),
        "disabled 时不应触发 zero IPs 警告: {lines}"
    );
}

#[test]
fn dynamic_whitelist_brief_excludes_snat_mss_egress_long_text() {
    let cfg = dynamic_whitelist_brief_config(
        AccessControlMode::Whitelist,
        true,
        &[("home", "home.example.com", true)],
        false,
    );
    let state = DynamicWhitelistState::default();
    let lines = format_dynamic_whitelist_brief_lines(&cfg, &state).join("\n");
    // 子菜单不应混入 SNAT / MSS / egress / 评估顺序等内容
    assert!(
        !lines.contains("SNAT（源地址改写）"),
        "动态白名单子菜单不应包含 SNAT 长段: {lines}"
    );
    assert!(
        !lines.contains("MSS clamp（TCP MSS 调整）"),
        "动态白名单子菜单不应包含 MSS 长段: {lines}"
    );
    assert!(
        !lines.contains("egress_control（目标 IP / IP 段限制）"),
        "动态白名单子菜单不应包含 egress 长段: {lines}"
    );
    assert!(
        !lines.contains("评估顺序：黑名单 > 白名单"),
        "动态白名单子菜单不应包含评估顺序长行: {lines}"
    );
    assert!(
        !lines.contains("组合策略 (access_control + GeoIP + egress + SNAT + MSS)"),
        "动态白名单子菜单不应展开完整组合策略: {lines}"
    );
}

#[test]
fn dynamic_whitelist_brief_hint_for_non_whitelist_mode() {
    let cfg = dynamic_whitelist_brief_config(
        AccessControlMode::Off,
        true,
        &[("home", "home.example.com", true)],
        false,
    );
    let state = DynamicWhitelistState::default();
    let lines = format_dynamic_whitelist_brief_lines(&cfg, &state).join("\n");
    assert!(
        lines.contains(
            "提示：当前 access_control.mode = off，动态白名单只会解析和显示状态，不参与来源放行。"
        ),
        "mode != whitelist 时应给出 off 提示: {lines}"
    );
}

#[test]
fn dynamic_whitelist_brief_hint_for_enabled_with_zero_domains() {
    let cfg = dynamic_whitelist_brief_config(AccessControlMode::Whitelist, true, &[], false);
    let state = DynamicWhitelistState::default();
    let lines = format_dynamic_whitelist_brief_lines(&cfg, &state).join("\n");
    assert!(
        lines.contains("提示：动态白名单已启用，但还没有配置 DDNS 域名。"),
        "enabled=true 且 domains=0 时应给出提示: {lines}"
    );
}

#[test]
fn dynamic_whitelist_brief_warn_for_whitelist_zero_current_ips() {
    let cfg = dynamic_whitelist_brief_config(
        AccessControlMode::Whitelist,
        true,
        &[("home", "home.example.com", true)],
        false,
    );
    let state = DynamicWhitelistState::default();
    let lines = format_dynamic_whitelist_brief_lines(&cfg, &state).join("\n");
    assert!(
        lines.contains(
            "警告：当前没有可用动态白名单 IP。若静态白名单也为空，可能导致所有来源被拒绝。"
        ),
        "whitelist 模式 + 0 dynamic IPs 时应给出警告: {lines}"
    );
}

#[test]
fn dynamic_whitelist_brief_no_warning_when_current_ips_present() {
    let cfg = dynamic_whitelist_brief_config(
        AccessControlMode::Whitelist,
        true,
        &[("home", "home.example.com", true)],
        false,
    );
    let state = DynamicWhitelistState {
        domains: vec![nat_common::dynamic_whitelist::DynamicWhitelistDomainState {
            name: "home".to_string(),
            domain: "home.example.com".to_string(),
            last_good_ips: vec!["203.0.113.10".to_string()],
            current_ips: vec!["203.0.113.10".to_string()],
            raw_ips: vec!["203.0.113.10".to_string()],
            effective_sources: vec!["203.0.113.10".to_string()],
            cidr_expand_ipv4: 32,
            resolved_at: Some("2026-05-28T00:00:00Z".to_string()),
            stale: false,
            error: None,
            ipv4: true,
            ipv6: false,
        }],
    };
    let lines = format_dynamic_whitelist_brief_lines(&cfg, &state).join("\n");
    assert!(lines.contains("raw IPs: 1"));
    assert!(lines.contains("effective sources: 1"));
    assert!(lines.contains("IPv4 CIDR 扩展: /32 精确 IP"));
    assert!(
        !lines.contains("警告：当前没有可用动态白名单 IP"),
        "raw IPs 非零时不应触发零 IP 警告: {lines}"
    );
}

#[test]
fn cidr_expand_label_renders_both_modes() {
    assert!(format_cidr_expand_label(32).contains("/32"));
    assert!(format_cidr_expand_label(32).contains("精确"));
    assert!(format_cidr_expand_label(24).contains("/24"));
    assert!(format_cidr_expand_label(24).contains("宽松"));
    assert!(format_cidr_expand_label(16).contains("非法值"));
}

#[test]
fn cidr_expand_save_reason_is_in_nft_affecting_list() {
    // CIDR mode change must trigger the "nft-affecting" save hint so the user knows
    // nat.service will re-apply rules in the next detection cycle.
    assert!(reason_affects_nft("dynamic_whitelist.cidr_expand.update"));
}

#[test]
fn cidr_expand_menu_lists_option_8_in_dynamic_whitelist_submenu() {
    let src = menu_src_non_test();
    // 子菜单必须暴露选项 8 (设置 IPv4 CIDR 扩展模式)，否则用户无入口切换 /32 ↔ /24。
    assert!(
        src.contains("8) 设置 IPv4 CIDR 扩展模式"),
        "动态 DDNS 来源白名单子菜单需新增「8) 设置 IPv4 CIDR 扩展模式」选项"
    );
}

#[test]
fn cidr_expand_warning_text_explains_256_addresses_and_double_confirm() {
    let src = menu_src_non_test();
    // /24 切换必须给出二次确认警告，明确说明影响范围（256 地址）和 [y/N] 默认拒绝。
    assert!(
        src.contains("最多放宽到 256 个 IPv4 地址"),
        "/24 切换需提示最多 256 个 IPv4 地址的影响"
    );
    assert!(
        src.contains("确认启用 /24 扩展？[y/N]"),
        "/24 切换需要二次确认且默认为 N"
    );
}

#[test]
fn dynamic_whitelist_menu_title_uses_simplified_name() {
    let src = menu_src_non_test();
    assert!(
        src.contains("动态 DDNS 来源白名单"),
        "子菜单标题应统一为「动态 DDNS 来源白名单」"
    );
    // 旧标题 v0.8.0 用「动态 DDNS 来源白名单管理」；v0.8.1 简化后不再有「管理」后缀
    assert!(
        !src.contains("动态 DDNS 来源白名单管理\n===="),
        "子菜单标题不应再带「管理」后缀"
    );
}
