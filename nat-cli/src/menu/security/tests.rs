use super::super::reason_affects_nft;
use super::super::tests::{brief_layout_config, make_config, menu_src_non_test, safe_write_dir};
use super::super::whitelist::{
    format_dynamic_whitelist_brief_lines, format_dynamic_whitelist_detail_lines,
    format_dynamic_whitelist_status_lines,
};
use super::*;
use nat_common::DynamicWhitelistDomainConfig;

#[test]
fn access_draft_keeps_pending_entries_and_nested_dynamic_changes() {
    let dir = safe_write_dir("access-draft");
    let path = dir.join("nat.toml");
    let mut draft = TomlConfig::from_toml_str("rules = []").unwrap();
    let mut saved = draft.clone();
    draft.access_control.mode = AccessControlMode::Whitelist;
    add_access_entry(&mut draft, "192.0.2.5".into());
    saved
        .dynamic_whitelist
        .domains
        .push(DynamicWhitelistDomainConfig {
            name: "alpha".into(),
            domain: "alpha.example.com".into(),
            enabled: true,
        });
    std::fs::write(&path, saved.to_toml_string().unwrap()).unwrap();

    let active =
        reload_with_access_draft(path.to_str().unwrap(), &draft, &saved.access_control).unwrap();
    assert_eq!(active.access_control.mode, AccessControlMode::Whitelist);
    assert_eq!(active.access_control.entries, ["192.0.2.5"]);
    assert_eq!(
        active.dynamic_whitelist.domains,
        saved.dynamic_whitelist.domains
    );
    let persisted = load_toml_config(path.to_str().unwrap()).unwrap();
    assert!(persisted.access_control.entries.is_empty());
    let details = format_dynamic_whitelist_detail_lines(&active, &DynamicWhitelistState::default());
    assert!(details.iter().any(|line| line == "1) name: alpha"));
}

#[test]
fn access_draft_refuses_concurrently_edited_static_entries() {
    let dir = safe_write_dir("access-conflict");
    let path = dir.join("nat.toml");
    let mut draft = TomlConfig::default();
    let original = draft.access_control.clone();
    let mut latest = draft.clone();
    add_access_entry(&mut draft, "192.0.2.5".into());
    add_access_entry(&mut latest, "192.0.2.6".into());
    std::fs::write(&path, latest.to_toml_string().unwrap()).unwrap();

    let err = reload_with_access_draft(path.to_str().unwrap(), &draft, &original).unwrap_err();
    assert!(err.to_string().contains("配置已被其他操作修改"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn manages_access_entries() {
    let mut config = TomlConfig::from_toml_str("rules = []").unwrap();
    add_access_entry(&mut config, "192.0.2.1".to_string());
    add_access_entry(&mut config, "192.0.2.1".to_string());
    add_access_entry(&mut config, "2001:db8::1".to_string());
    assert_eq!(config.access_control.entries.len(), 2);
    assert_eq!(delete_access_entry(&mut config, 0).unwrap(), "192.0.2.1");
    clear_access_entries(&mut config);
    assert!(config.access_control.entries.is_empty());
}

#[test]
fn combined_policy_shows_and_for_blacklist_plus_geoip() {
    let cfg = make_config(
        AccessControlMode::Blacklist,
        &["8.8.8.8"],
        true,
        true,
        false,
    );
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(lines.contains("access_control（自定义来源 IP 限制）：模式=blacklist entries=1"));
    assert!(lines.contains("GeoIP 来源限制（国家/地区 IP）：转发端口=enabled SSH=disabled"));
    assert!(lines.contains(
        "评估顺序：黑名单 > 白名单（静态 + dynamic_whitelist）> GeoIP（同时启用 = AND）"
    ));
    assert!(lines.contains("允许 = 不在黑名单 AND 属于 CN/LAN"));
}

#[test]
fn combined_policy_shows_and_for_whitelist_plus_geoip() {
    let cfg = make_config(
        AccessControlMode::Whitelist,
        &["1.2.3.4", "5.6.7.0/24"],
        true,
        true,
        false,
    );
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(lines.contains("access_control（自定义来源 IP 限制）：模式=whitelist entries=2"));
    assert!(lines.contains("允许 = 在白名单（静态 + dynamic_whitelist）AND 属于 CN/LAN"));
}

#[test]
fn combined_policy_no_restriction_when_both_off() {
    let cfg = make_config(AccessControlMode::Off, &[], false, false, false);
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(lines.contains("允许 = 所有来源"));
}

#[test]
fn combined_policy_geoip_only_when_access_control_off() {
    let cfg = make_config(AccessControlMode::Off, &[], true, true, false);
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(lines.contains("允许 = 属于 CN/LAN"));
}

#[test]
fn combined_policy_blacklist_only_when_geoip_forward_off() {
    let cfg = make_config(
        AccessControlMode::Blacklist,
        &["8.8.8.8"],
        true,
        false,
        true,
    );
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(lines.contains("GeoIP 来源限制（国家/地区 IP）：转发端口=disabled SSH=enabled"));
    assert!(lines.contains("允许 = 不在黑名单"));
    assert!(!lines.contains("AND 属于 CN/LAN"));
}

#[test]
fn combined_policy_includes_egress_snat_mss() {
    let mut cfg = make_config(AccessControlMode::Off, &[], false, false, false);
    cfg.egress_control.enabled = true;
    cfg.egress_control.allowed_target_cidrs = vec!["10.100.0.0/24".to_string()];
    cfg.snat.mode = SnatMode::Fixed;
    cfg.snat.fixed_source_ip = "10.100.0.10".to_string();
    cfg.mss_clamp.enabled = true;
    cfg.mss_clamp.size = 1452;
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(
        lines.contains("egress_control（目标 IP / IP 段限制）：enabled allowed_target_cidrs=1")
    );
    assert!(lines.contains("SNAT（源地址改写）：fixed snat to 10.100.0.10"));
    assert!(lines.contains("MSS clamp（TCP MSS 调整）：enabled size=1452"));
    assert!(lines.contains("最终目标策略：仅允许转发到 allowed_target_cidrs 内的目标 IP"));
    assert!(lines.contains(
            "说明：access_control / dynamic_whitelist / GeoIP 是来源 IP 限制；egress_control 是目标 IP 限制；SNAT 是源地址改写；MSS clamp 是 TCP MSS 调整。"
        ));
}

#[test]
fn combined_policy_describes_snat_off_and_empty_egress() {
    let mut cfg = make_config(AccessControlMode::Off, &[], false, false, false);
    cfg.snat.mode = SnatMode::Off;
    cfg.egress_control.enabled = true;
    cfg.egress_control.allowed_target_cidrs = Vec::new();
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(lines.contains("SNAT（源地址改写）：off（不生成 SNAT 规则）"));
    assert!(lines.contains(
        "最终目标策略：egress_control 已启用但 allowed_target_cidrs 为空，所有转发规则都会被跳过"
    ));
}

#[test]
fn combined_policy_emits_off_route_warning_for_snat_off() {
    let mut cfg = make_config(AccessControlMode::Off, &[], false, false, false);
    cfg.snat.mode = SnatMode::Off;
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(
        lines.contains("警告：未生成 SNAT，需自行保证回程路由"),
        "SNAT=off must trigger return-route warning in CLI status"
    );
    assert!(
        lines.contains("普通 VPS 推荐 masquerade"),
        "warning should also suggest masquerade for ordinary VPS"
    );
}

#[test]
fn combined_policy_emits_ipv4_only_hint_for_snat_fixed() {
    let mut cfg = make_config(AccessControlMode::Off, &[], false, false, false);
    cfg.snat.mode = SnatMode::Fixed;
    cfg.snat.fixed_source_ip = "10.100.0.10".to_string();
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(
        lines.contains("fixed SNAT 第一版仅支持 IPv4"),
        "fixed SNAT should advertise its IPv4-only limitation"
    );
}

#[test]
fn combined_policy_emits_mss_scope_hint_when_enabled() {
    let mut cfg = make_config(AccessControlMode::Off, &[], false, false, false);
    cfg.mss_clamp.enabled = true;
    let lines = format_combined_policy_status(&cfg).join("\n");
    assert!(
        lines.contains("MSS clamp 仅作用于本项目转发相关 TCP 流量"),
        "enabled MSS clamp should advertise its scope"
    );
    assert!(
        lines.contains("不影响 UDP 或非本项目端口"),
        "enabled MSS clamp should clarify it does not touch UDP / other ports"
    );
}

#[test]
fn combined_policy_no_off_warning_when_snat_masquerade_or_fixed() {
    let cfg_masq = make_config(AccessControlMode::Off, &[], false, false, false);
    let lines_masq = format_combined_policy_status(&cfg_masq).join("\n");
    assert!(!lines_masq.contains("警告：未生成 SNAT"));

    let mut cfg_fixed = make_config(AccessControlMode::Off, &[], false, false, false);
    cfg_fixed.snat.mode = SnatMode::Fixed;
    cfg_fixed.snat.fixed_source_ip = "10.100.0.10".to_string();
    let lines_fixed = format_combined_policy_status(&cfg_fixed).join("\n");
    assert!(!lines_fixed.contains("警告：未生成 SNAT"));
}

#[test]
fn ssh_connection_parses_ipv4_source() {
    let detected = detect_ssh_source_from_env_vars(|name| match name {
        "SSH_CONNECTION" => Some("198.51.100.7 54321 203.0.113.10 22".to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(detected.ip.to_string(), "198.51.100.7");
    assert_eq!(detected.detected_from, "SSH_CONNECTION");
}

#[test]
fn ssh_client_parses_ipv4_source() {
    let detected = detect_ssh_source_from_env_vars(|name| match name {
        "SSH_CLIENT" => Some("198.51.100.8 54321 22".to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(detected.ip.to_string(), "198.51.100.8");
    assert_eq!(detected.detected_from, "SSH_CLIENT");
}

#[test]
fn ssh_connection_takes_priority_over_ssh_client() {
    let detected = detect_ssh_source_from_env_vars(|name| match name {
        "SSH_CONNECTION" => Some("198.51.100.9 54321 203.0.113.10 22".to_string()),
        "SSH_CLIENT" => Some("198.51.100.10 54321 22".to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(detected.ip.to_string(), "198.51.100.9");
    assert_eq!(detected.detected_from, "SSH_CONNECTION");
}

#[test]
fn ssh_source_detection_returns_none_without_env() {
    assert!(detect_ssh_source_from_env_vars(|_| None).is_none());
}

#[test]
fn ssh_source_cidr_candidates_cover_ipv4_32_ipv4_24_and_ipv6_128() {
    let ipv4: IpAddr = "198.51.100.7".parse().unwrap();
    let ipv6: IpAddr = "2001:db8::7".parse().unwrap();
    assert_eq!(ssh_source_exact_cidr(ipv4), "198.51.100.7/32");
    assert_eq!(
        ssh_source_ipv4_24_cidr("198.51.100.7".parse().unwrap()),
        "198.51.100.0/24"
    );
    assert_eq!(ssh_source_exact_cidr(ipv6), "2001:db8::7/128");
}

#[test]
fn ssh_source_add_refuses_blacklist_mode() {
    let mut cfg = brief_layout_config(AccessControlMode::Blacklist, &[], false, false, false, &[]);
    let result = add_ssh_source_entry_to_config(&mut cfg, "198.51.100.7/32").unwrap();
    assert_eq!(result, SshSourceAddOutcome::RefusedBlacklist);
    assert!(cfg.access_control.entries.is_empty());
}

#[test]
fn ssh_source_add_allows_off_mode_without_enabling_whitelist() {
    let mut cfg = brief_layout_config(AccessControlMode::Off, &[], false, false, false, &[]);
    let result = add_ssh_source_entry_to_config(&mut cfg, "198.51.100.7/32").unwrap();
    assert_eq!(
        result,
        SshSourceAddOutcome::Added {
            cidr: "198.51.100.7/32".to_string()
        }
    );
    assert_eq!(cfg.access_control.mode, AccessControlMode::Off);
    assert_eq!(cfg.access_control.entries, vec!["198.51.100.7/32"]);
}

#[test]
fn ssh_source_add_allows_whitelist_mode() {
    let mut cfg = brief_layout_config(AccessControlMode::Whitelist, &[], false, false, false, &[]);
    let result = add_ssh_source_entry_to_config(&mut cfg, "198.51.100.7/32").unwrap();
    assert!(matches!(result, SshSourceAddOutcome::Added { .. }));
    assert_eq!(cfg.access_control.mode, AccessControlMode::Whitelist);
    assert_eq!(cfg.access_control.entries, vec!["198.51.100.7/32"]);
}

#[test]
fn ssh_source_add_deduplicates_existing_entry() {
    let mut cfg = brief_layout_config(
        AccessControlMode::Whitelist,
        &["198.51.100.7/32"],
        false,
        false,
        false,
        &[],
    );
    let result = add_ssh_source_entry_to_config(&mut cfg, "198.51.100.7/32").unwrap();
    assert_eq!(
        result,
        SshSourceAddOutcome::AlreadyExists {
            cidr: "198.51.100.7/32".to_string()
        }
    );
    assert_eq!(cfg.access_control.entries, vec!["198.51.100.7/32"]);
}

#[test]
fn ssh_source_add_accepts_ipv4_24_and_ipv6_128() {
    let mut cfg = brief_layout_config(AccessControlMode::Off, &[], false, false, false, &[]);
    assert!(matches!(
        add_ssh_source_entry_to_config(&mut cfg, "198.51.100.0/24").unwrap(),
        SshSourceAddOutcome::Added { .. }
    ));
    assert!(matches!(
        add_ssh_source_entry_to_config(&mut cfg, "2001:db8::7/128").unwrap(),
        SshSourceAddOutcome::Added { .. }
    ));
    assert_eq!(
        cfg.access_control.entries,
        vec!["198.51.100.0/24", "2001:db8::7/128"]
    );
}

#[test]
fn ssh_source_add_reason_is_nft_affecting_and_audit_has_expected_detail() {
    assert!(reason_affects_nft("access_control.ssh_source.add"));
    let dir = std::env::temp_dir().join(format!(
        "nat-ssh-source-audit-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_file = dir.join("audit.log");
    let audit_cfg = AuditConfig {
        enabled: true,
        file: audit_file.to_string_lossy().to_string(),
        ..Default::default()
    };
    let detection = SshSourceDetection {
        ip: "198.51.100.7".parse().unwrap(),
        detected_from: "SSH_CONNECTION",
    };
    audit_ssh_source_add(&audit_cfg, &detection, "198.51.100.7/32");
    let raw = std::fs::read_to_string(&audit_file).unwrap();
    assert!(raw.contains("\"action\":\"access_control.ssh_source.add\""));
    assert!(raw.contains("\"result\":\"ok\""));
    assert!(raw.contains("\"ip\":\"198.51.100.7\""));
    assert!(raw.contains("\"cidr\":\"198.51.100.7/32\""));
    assert!(raw.contains("\"detected_from\":\"SSH_CONNECTION\""));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn access_control_brief_lines_show_summary_not_long_combined_policy() {
    let cfg = brief_layout_config(AccessControlMode::Off, &[], false, false, false, &[]);
    let state = DynamicWhitelistState::default();
    let lines = format_access_control_brief_lines_with_state(&cfg, &state).join("\n");
    assert!(lines.contains("来源访问控制："));
    assert!(lines.contains("mode: off"));
    assert!(lines.contains("静态 entries: 0"));
    assert!(lines.contains("dynamic_whitelist: disabled, domains=0, current_ips=0, stale=0"));
    assert!(lines.contains("cidr_expand_ipv4: false"));
    assert!(lines.contains("GeoIP forward: disabled"));
    assert!(lines.contains("SSH GeoIP: disabled"));
    assert!(lines.contains("global forwarding: enabled"));
    assert!(lines.contains("最终来源判断："));
    assert!(lines.contains("whitelist 模式：静态 entries OR dynamic_whitelist"));
    // 简洁页面不应包含 SNAT / MSS / egress / 完整组合策略标题块
    assert!(
        !lines.contains("组合策略 (access_control + GeoIP + egress + SNAT + MSS)"),
        "简洁页面不应展开完整组合策略标题: {lines}"
    );
    assert!(
        !lines.contains("SNAT（源地址改写）"),
        "简洁页面不应包含 SNAT 长段: {lines}"
    );
    assert!(
        !lines.contains("MSS clamp（TCP MSS 调整）"),
        "简洁页面不应包含 MSS 长段: {lines}"
    );
    assert!(
        !lines.contains("egress_control（目标 IP / IP 段限制）"),
        "简洁页面不应包含 egress 长段: {lines}"
    );
    assert!(
        !lines.contains("评估顺序：黑名单 > 白名单"),
        "简洁页面不应包含评估顺序长行: {lines}"
    );
    assert!(
        !lines.contains("最终目标策略："),
        "简洁页面不应包含最终目标策略行: {lines}"
    );
    // 但必须保留来源与目标限制的边界说明
    assert!(lines.contains("egress_control 是目标 IP 限制，不在此处管理。"));
}

#[test]
fn access_control_brief_lines_reflect_whitelist_and_geoip_counts() {
    let cfg = brief_layout_config(
        AccessControlMode::Whitelist,
        &["1.2.3.4", "5.6.7.0/24"],
        true,
        true,
        true,
        &[("home", "home.example.com", true)],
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
            stale: true,
            error: None,
            ipv4: true,
            ipv6: false,
        }],
    };
    let lines = format_access_control_brief_lines_with_state(&cfg, &state).join("\n");
    assert!(lines.contains("mode: whitelist"));
    assert!(lines.contains("静态 entries: 2"));
    assert!(lines.contains("dynamic_whitelist: enabled, domains=1, current_ips=1, stale=1"));
    assert!(lines.contains("GeoIP forward: enabled"));
    assert!(lines.contains("SSH GeoIP: enabled"));
    assert!(lines.contains("global forwarding: enabled"));
}

#[test]
fn access_control_brief_lines_warn_when_global_disabled() {
    let mut cfg = brief_layout_config(AccessControlMode::Off, &[], false, false, false, &[]);
    cfg.global.enabled = false;
    let state = DynamicWhitelistState::default();
    let lines = format_access_control_brief_lines_with_state(&cfg, &state).join("\n");
    assert!(lines.contains("global forwarding: disabled"));
    assert!(lines.contains("global forwarding 当前为 disabled"));
    assert!(lines.contains("所有转发规则都会临时停用"));
}

#[test]
fn access_control_brief_lines_warn_when_whitelist_has_no_sources() {
    let cfg = brief_layout_config(AccessControlMode::Whitelist, &[], false, false, false, &[]);
    let state = DynamicWhitelistState::default();
    let lines = format_access_control_brief_lines_with_state(&cfg, &state).join("\n");
    assert!(lines.contains("warning: whitelist 模式下静态 entries=0"));
}

#[test]
fn access_control_brief_lines_note_dynamic_whitelist_inactive_outside_whitelist_mode() {
    let cfg = brief_layout_config(
        AccessControlMode::Off,
        &[],
        false,
        false,
        true,
        &[("home", "home.example.com", true)],
    );
    let state = DynamicWhitelistState::default();
    let lines = format_access_control_brief_lines_with_state(&cfg, &state).join("\n");
    assert!(lines.contains("动态白名单只解析和显示状态，不参与放行"));
}

#[test]
fn access_control_menu_lists_ssh_detection_detail_entry_and_save_apply_renumbered() {
    let src = menu_src_non_test();
    assert!(
        src.contains("8) 动态 DDNS 来源白名单"),
        "8) 仍指向动态 DDNS 来源白名单子菜单"
    );
    assert!(
        src.contains("9) 查询来源 IP 命中情况"),
        "白名单 / 黑名单管理应新增「查询来源 IP 命中情况」入口"
    );
    assert!(
        src.contains("10) 检测当前 SSH 来源 IP"),
        "白名单 / 黑名单管理应新增「检测当前 SSH 来源 IP」入口"
    );
    assert!(
        src.contains("11) 查看来源策略详情"),
        "查看来源策略详情应顺延为 11)"
    );
    assert!(src.contains("12) 保存并应用"), "保存并应用顺延为 12)");
    // 旧的 9) 保存并应用编号不应再出现在白名单/黑名单菜单文本块
    assert!(
        !src.contains("9) 保存并应用"),
        "保存并应用不应继续占用 9 号位"
    );
}

#[test]
fn source_policy_detail_lines_still_show_full_combined_policy() {
    let cfg = brief_layout_config(
        AccessControlMode::Whitelist,
        &["1.2.3.4"],
        true,
        false,
        true,
        &[("home", "home.example.com", true)],
    );
    let detail = format_source_policy_detail_lines(&cfg).join("\n");
    // 详情页应包含完整组合策略标题与评估顺序、SNAT、MSS、egress、说明
    assert!(detail.contains("组合策略 (access_control + GeoIP + egress + SNAT + MSS)"));
    assert!(detail.contains(
        "评估顺序：黑名单 > 白名单（静态 + dynamic_whitelist）> GeoIP（同时启用 = AND）"
    ));
    assert!(detail.contains("SNAT（源地址改写）"));
    assert!(detail.contains("MSS clamp（TCP MSS 调整）"));
    assert!(detail.contains("egress_control（目标 IP / IP 段限制）"));
    assert!(detail.contains(
            "说明：access_control / dynamic_whitelist / GeoIP 是来源 IP 限制；egress_control 是目标 IP 限制；SNAT 是源地址改写；MSS clamp 是 TCP MSS 调整。"
        ));
}

fn source_query_config(
    mode: AccessControlMode,
    entries: &[&str],
    dynamic_enabled: bool,
    cidr_expand_ipv4: u8,
) -> TomlConfig {
    let mut cfg = brief_layout_config(
        mode,
        entries,
        false,
        false,
        dynamic_enabled,
        &[("home", "home.example.com", true)],
    );
    cfg.dynamic_whitelist.cidr_expand_ipv4 = cidr_expand_ipv4;
    cfg
}

fn dynamic_state_with_home(
    current_ips: &[&str],
    effective_sources: &[&str],
) -> DynamicWhitelistState {
    DynamicWhitelistState {
        domains: vec![nat_common::dynamic_whitelist::DynamicWhitelistDomainState {
            name: "home".to_string(),
            domain: "home.example.com".to_string(),
            last_good_ips: current_ips.iter().map(|ip| ip.to_string()).collect(),
            current_ips: current_ips.iter().map(|ip| ip.to_string()).collect(),
            raw_ips: current_ips.iter().map(|ip| ip.to_string()).collect(),
            effective_sources: effective_sources
                .iter()
                .map(|source| source.to_string())
                .collect(),
            cidr_expand_ipv4: if effective_sources
                .iter()
                .any(|source| source.contains("/24"))
            {
                24
            } else {
                32
            },
            resolved_at: Some("2026-05-28T00:00:00Z".to_string()),
            stale: false,
            error: None,
            ipv4: true,
            ipv6: false,
        }],
    }
}

fn query_lines(config: &TomlConfig, state: &DynamicWhitelistState, ip: &str) -> String {
    format_source_ip_match_lines(config, state, ip)
        .unwrap()
        .join("\n")
}

#[test]
fn source_ip_query_hits_static_whitelist() {
    let cfg = source_query_config(AccessControlMode::Whitelist, &["1.2.3.0/24"], false, 32);
    let lines = query_lines(&cfg, &DynamicWhitelistState::default(), "1.2.3.4");
    assert!(lines.contains("来源 IP 命中查询"));
    assert!(lines.contains("静态 entries: 命中 1.2.3.0/24"));
    assert!(lines.contains("允许：是"));
    assert!(lines.contains("whitelist 模式下命中静态白名单"));
}

#[test]
fn source_ip_query_misses_static_whitelist() {
    let cfg = source_query_config(AccessControlMode::Whitelist, &["5.6.7.0/24"], false, 32);
    let lines = query_lines(&cfg, &DynamicWhitelistState::default(), "1.2.3.4");
    assert!(lines.contains("静态 entries: 未命中"));
    assert!(lines.contains("允许：否"));
    assert!(lines.contains("未命中静态白名单或 dynamic_whitelist"));
}

#[test]
fn source_ip_query_hits_dynamic_current_ip() {
    let cfg = source_query_config(AccessControlMode::Whitelist, &[], true, 32);
    let state = dynamic_state_with_home(&["203.0.113.10"], &["203.0.113.10"]);
    let lines = query_lines(&cfg, &state, "203.0.113.10");
    assert!(lines.contains("当前动态 IP: 命中"));
    assert!(lines.contains("命中来源: home.example.com"));
    assert!(lines.contains("whitelist 模式下命中 dynamic_whitelist"));
    assert!(lines.contains("允许：是"));
}

#[test]
fn source_ip_query_dynamic_cidr_expand_false_matches_only_32() {
    let cfg = source_query_config(AccessControlMode::Whitelist, &[], true, 32);
    let state = dynamic_state_with_home(&["203.0.113.10"], &["203.0.113.10"]);
    let lines = query_lines(&cfg, &state, "203.0.113.11");
    assert!(lines.contains("cidr_expand_ipv4: false"));
    assert!(lines.contains("当前动态 IP: 未命中"));
    assert!(lines.contains("允许：否"));
}

#[test]
fn source_ip_query_dynamic_cidr_expand_true_matches_24() {
    let cfg = source_query_config(AccessControlMode::Whitelist, &[], true, 24);
    let state = dynamic_state_with_home(&["203.0.113.10"], &["203.0.113.0/24"]);
    let lines = query_lines(&cfg, &state, "203.0.113.99");
    assert!(lines.contains("cidr_expand_ipv4: true"));
    assert!(lines.contains("当前动态 IP: 命中"));
    assert!(lines.contains("扩展网段: 203.0.113.0/24"));
    assert!(lines.contains("允许：是"));
}

#[test]
fn source_ip_query_blacklist_hit_refuses_first() {
    let cfg = source_query_config(AccessControlMode::Blacklist, &["1.2.3.4"], true, 32);
    let state = dynamic_state_with_home(&["1.2.3.4"], &["1.2.3.4"]);
    let lines = query_lines(&cfg, &state, "1.2.3.4");
    assert!(lines.contains("blacklist: 命中 1.2.3.4"));
    assert!(lines.contains("blacklist 命中，优先拒绝"));
    assert!(lines.contains("允许：否"));
}

#[test]
fn source_ip_query_access_control_off_reports_unrestricted_source() {
    let cfg = source_query_config(AccessControlMode::Off, &[], false, 32);
    let lines = query_lines(&cfg, &DynamicWhitelistState::default(), "1.2.3.4");
    assert!(lines.contains("mode: off"));
    assert!(lines.contains("access_control=off，来源未受白名单限制"));
    assert!(lines.contains("允许：是"));
}

#[test]
fn source_ip_query_geoip_enabled_but_data_unavailable_is_unknown() {
    let dir = std::env::temp_dir().join(format!(
        "nat-source-query-geoip-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = source_query_config(AccessControlMode::Off, &[], false, 32);
    cfg.geoip.enabled = true;
    cfg.geoip.forward.enabled = true;
    cfg.geoip.cn4_file = dir.join("missing-cn4.nft").to_string_lossy().to_string();
    let lines = query_lines(&cfg, &DynamicWhitelistState::default(), "1.2.3.4");
    assert!(lines.contains("forward: enabled"));
    assert!(lines.contains("结果: 数据不可用"));
    assert!(lines.contains("允许：无法完全判断"));
    assert!(lines.contains("GeoIP 数据不可用，无法完全判断"));
}

#[test]
fn source_ip_query_ipv6_dynamic_whitelist_not_enabled_is_explicit() {
    let mut cfg = source_query_config(AccessControlMode::Whitelist, &[], true, 32);
    cfg.dynamic_whitelist.resolve_ipv6 = false;
    let state = dynamic_state_with_home(&["203.0.113.10"], &["203.0.113.10"]);
    let lines = query_lines(&cfg, &state, "2001:db8::1");
    assert!(lines.contains("当前动态 IP: 不适用 / 未启用 IPv6 dynamic whitelist"));
}

#[test]
fn cached_sources_match_query_and_empty_guard_after_config_changes() {
    let mut cfg = source_query_config(AccessControlMode::Whitelist, &[], true, 32);
    let ip = "2001:db8::7";
    let mut state = dynamic_state_with_home(&[ip], &[ip]);
    state.domains[0].ipv6 = true;

    assert!(whitelist_empty_lock_warning_needed(&cfg, &state, &[]));
    assert!(query_lines(&cfg, &state, ip).contains("允许：否"));
    cfg.dynamic_whitelist.resolve_ipv6 = true;
    assert!(!whitelist_empty_lock_warning_needed(&cfg, &state, &[]));
    assert!(query_lines(&cfg, &state, ip).contains("允许：是"));

    state.domains[0].stale = true;
    cfg.dynamic_whitelist.use_last_good_on_dns_failure = false;
    assert!(whitelist_empty_lock_warning_needed(&cfg, &state, &[]));
    assert!(query_lines(&cfg, &state, ip).contains("允许：否"));
    let detail = format_dynamic_whitelist_detail_lines(&cfg, &state).join("\n");
    assert!(detail.contains("current_ips: (empty)"));
    assert!(detail.contains("effective_sources: (empty)"));
    assert!(detail.contains("last_good_ips: 2001:db8::7"));

    cfg.dynamic_whitelist.use_last_good_on_dns_failure = true;
    state.domains[0].current_ips.clear();
    assert!(whitelist_empty_lock_warning_needed(&cfg, &state, &[]));
}

#[test]
fn file_whitelist_query_summary_detail_and_guard_use_the_same_sources() {
    let file = safe_write_dir("file-whitelist").join("ips.txt");
    let content = "# office\n192.0.2.1\n192.0.2.1\n198.51.100.0/24\n2001:db8::/64\n";
    std::fs::write(&file, content).unwrap();
    let mut cfg = source_query_config(AccessControlMode::Whitelist, &[], true, 24);
    cfg.dynamic_whitelist.domains.clear();
    cfg.dynamic_whitelist.resolve_ipv6 = false;
    cfg.dynamic_whitelist.file_sources = vec![file.to_string_lossy().to_string()];
    let state = DynamicWhitelistState::default();
    let files = dynamic_whitelist::file_sources_for_config(&cfg.dynamic_whitelist).unwrap();
    assert!(!whitelist_empty_lock_warning_needed(&cfg, &state, &files));
    let hit = query_lines(&cfg, &state, "198.51.100.99");
    assert!(hit.contains("文件白名单 198.51.100.0/24"));
    assert!(!hit.contains("扩展网段"));
    assert!(hit.contains("允许：是"));
    assert!(query_lines(&cfg, &state, "192.0.2.2").contains("允许：否"));
    assert!(query_lines(&cfg, &state, "2001:db8::1").contains("允许：是"));
    let brief = format_dynamic_whitelist_brief_lines(&cfg, &state).join("\n");
    assert!(brief.contains("effective sources: 3"));
    assert!(!brief.contains("没有配置 DDNS") && !brief.contains("警告"));
    let access = format_access_control_brief_lines_with_state(&cfg, &state).join("\n");
    assert!(access.contains("effective sources: 3") && !access.contains("warning:"));
    let detail = format_dynamic_whitelist_detail_lines(&cfg, &state).join("\n");
    assert!(detail.contains("ips.txt") && detail.contains("2001:db8::/64"));
    cfg.access_control.mode = AccessControlMode::Blacklist;
    cfg.access_control.entries = vec!["192.0.2.1".to_string()];
    assert!(query_lines(&cfg, &state, "192.0.2.1").contains("允许：否"));
    assert_eq!(std::fs::read_to_string(file).unwrap(), content);
}

#[test]
fn file_whitelist_status_deduplicates_ddns_and_file_entries() {
    let file = safe_write_dir("file-ddns").join("ips.txt");
    std::fs::write(&file, "203.0.113.0/24\n192.0.2.1\n").unwrap();
    let mut cfg = source_query_config(AccessControlMode::Whitelist, &[], true, 24);
    cfg.dynamic_whitelist.file_sources = vec![file.to_string_lossy().to_string()];
    let state = dynamic_state_with_home(&["203.0.113.10"], &["203.0.113.0/24"]);
    let status = format_dynamic_whitelist_status_lines(&cfg, &state).join("\n");
    assert!(status.contains("当前 raw IP 数量: 1"));
    assert!(status.contains("当前 effective sources 数量: 2"));
}

#[test]
fn file_whitelist_missing_invalid_and_disabled_are_distinct() {
    let file = safe_write_dir("file-errors").join("ips.txt");
    let mut cfg = source_query_config(AccessControlMode::Whitelist, &[], true, 32);
    cfg.dynamic_whitelist.file_sources = vec![file.to_string_lossy().to_string()];
    let state = DynamicWhitelistState::default();
    let files = dynamic_whitelist::file_sources_for_config(&cfg.dynamic_whitelist).unwrap();
    assert!(whitelist_empty_lock_warning_needed(&cfg, &state, &files));
    assert!(query_lines(&cfg, &state, "192.0.2.1").contains("允许：否"));
    assert!(!file.exists());
    std::fs::write(&file, "192.0.2.1\ninvalid\n").unwrap();
    let error = format_source_ip_match_lines(&cfg, &state, "192.0.2.1").unwrap_err();
    assert!(error.contains("ips.txt:2"));
    let status = format_dynamic_whitelist_status_lines(&cfg, &state).join("\n");
    assert!(status.contains("ips.txt:2") && !status.contains("WARN："));
    cfg.dynamic_whitelist.enabled = false;
    assert!(query_lines(&cfg, &state, "192.0.2.1").contains("允许：否"));
    assert!(
        format_dynamic_whitelist_detail_lines(&cfg, &state)
            .join("\n")
            .contains("未读取文件来源")
    );
}

#[test]
fn whitelist_empty_lock_warning_triggers_without_static_or_dynamic_ip() {
    let cfg = source_query_config(AccessControlMode::Off, &[], true, 32);
    assert!(whitelist_empty_lock_warning_needed(
        &cfg,
        &DynamicWhitelistState::default(),
        &[]
    ));
}

#[test]
fn whitelist_empty_lock_warning_cancel_keeps_mode_unchanged() {
    let mut cfg = source_query_config(AccessControlMode::Off, &[], true, 32);
    let result = apply_whitelist_mode_with_empty_guard(
        "/tmp/not-used-nat.toml",
        &mut cfg,
        &DynamicWhitelistState::default(),
        &[],
        false,
    );
    assert_eq!(result, WhitelistModeApplyResult::CancelledByEmptyWarning);
    assert_eq!(cfg.access_control.mode, AccessControlMode::Off);
}

#[test]
fn whitelist_empty_lock_warning_override_writes_audit_warn() {
    let dir = std::env::temp_dir().join(format!(
        "nat-whitelist-empty-override-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("audit.log");
    let toml_path = dir.join("nat.toml");
    let mut cfg = source_query_config(AccessControlMode::Off, &[], true, 32);
    cfg.audit.enabled = true;
    cfg.audit.file = audit_path.to_string_lossy().to_string();
    std::fs::write(&toml_path, cfg.to_toml_string().unwrap()).unwrap();
    let result = apply_whitelist_mode_with_empty_guard(
        toml_path.to_str().unwrap(),
        &mut cfg,
        &DynamicWhitelistState::default(),
        &[],
        true,
    );
    assert_eq!(result, WhitelistModeApplyResult::Applied);
    assert_eq!(cfg.access_control.mode, AccessControlMode::Whitelist);
    let raw = std::fs::read_to_string(&audit_path).unwrap();
    assert!(raw.contains("\"action\":\"access_control.whitelist.empty_override\""));
    assert!(raw.contains("\"result\":\"warn\""));
}
