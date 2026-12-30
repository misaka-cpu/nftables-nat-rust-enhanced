use super::*;

#[test]
fn connectivity_report_snat_section_shows_default_for_rule_without_snat_ip() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::Active,
        checked_nft_status(nat_common::forward_test::NftDetectionVerdict::Applied),
        Some(true),
    );
    let lines = render_connectivity_report_lines(&report).join("\n");
    assert!(lines.contains("4. SNAT 出口诊断"));
    assert!(lines.contains("- snat_ip：default"));
    assert!(lines.contains("不适用（规则未配置 snat_ip"));
    assert!(lines.contains("不能替代从公网外部"));
    // 默认无 snat_ip，不应产生 per-rule snat_ip 缺失告警。
    assert!(!conclusion_text(&lines).contains("未发现 snat to"));
}

#[test]
fn connectivity_report_warns_when_per_rule_snat_ip_missing_in_nft() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let mut report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::Active,
        checked_nft_status(nat_common::forward_test::NftDetectionVerdict::Applied),
        Some(true),
    );
    report.snat = SnatEgressReport {
        plan: nat_common::forward_test::snat_plan(
            Some("198.51.100.20"),
            "ipv4",
            "masquerade",
            "",
            None,
        ),
        nft_snat_to: SnatNftCheck::Missing("198.51.100.20".to_string()),
        system_egress_ip: Some("203.0.113.1".to_string()),
        route_from_snat: nat_common::forward_test::EgressProbe::Ok(
            "from 198.51.100.20 可路由".to_string(),
        ),
        curl_egress: nat_common::forward_test::EgressProbe::Warn("curl 不可用".to_string()),
    };
    let lines = render_connectivity_report_lines(&report).join("\n");
    assert!(lines.contains("- snat 模式：per-rule"));
    assert!(lines.contains("- snat_ip：198.51.100.20"));
    assert!(lines.contains("nft snat to 198.51.100.20：not found"));
    assert!(lines.contains("curl --interface snat_ip：warn"));
    assert!(conclusion_text(&lines).contains("未发现 snat to 198.51.100.20"));
}

#[test]
fn print_nft_detection_block_smoke() {
    // 仅冒烟：构造 presence + rule + 调用，不 panic 即可（输出走 stdout）。
    let presence = nat_common::forward_test::NftRulePresence {
        nat_rule_v4_found: true,
        forward_out_v4_found: true,
        forward_in_v4_found: true,
        protocol_tcp_seen: true,
        ..Default::default()
    };
    let rule = nat_common::forward_test::TestableRule {
        index: 0,
        id: "r0".to_string(),
        label: "smoke".to_string(),
        r#type: "single".to_string(),
        sport: 30080,
        target: "example.com".to_string(),
        resolved_ip: Some("1.2.3.4".to_string()),
        dport: 80,
        protocol: "tcp".to_string(),
        ip_version: "ipv4".to_string(),
    };
    print_nft_detection_block(
        &presence,
        nat_common::forward_test::NftDetectionVerdict::Applied,
        &rule,
        true,
        true,
        "apply.success @ 2026-05-19 20:00:00 CST",
        300,
    );
    // 用 Unconfirmed 路径再走一次：检测器没找到但 service active + apply ok
    print_nft_detection_block(
        &Default::default(),
        nat_common::forward_test::NftDetectionVerdict::Unconfirmed,
        &rule,
        true,
        true,
        "apply.success @ 2026-05-19 20:00:00 CST",
        300,
    );
}

fn sample_resolution_display() -> RuleResolutionDisplay {
    RuleResolutionDisplay {
        target_kind: "IP".to_string(),
        resolved_ip_label: "93.184.216.34".to_string(),
        last_good_label: "none (IP target)".to_string(),
        notes: Vec::new(),
    }
}

fn sample_last_apply_success() -> LastApplyDisplay {
    LastApplyDisplay {
        state: LastApplyState::Success,
        time_label: Some("2026-05-19 20:00:00 CST".to_string()),
    }
}

fn checked_nft_status(
    verdict: nat_common::forward_test::NftDetectionVerdict,
) -> NftConnectivityStatus {
    NftConnectivityStatus::Checked {
        self_nat: ProbeState::Found,
        self_filter: ProbeState::Found,
        verdict,
        counters: Some(nat_common::forward_test::RuleTestCounters::default()),
        counter_warning: None,
    }
}

fn sample_connectivity_report<'a>(
    rule: &'a nat_common::forward_test::TestableRule,
    rule_enabled: bool,
    nat_service: NatServiceStatus,
    nft: NftConnectivityStatus,
    target_tcp: Option<bool>,
) -> ConnectivityReport<'a> {
    ConnectivityReport {
        rule,
        global_enabled: true,
        rule_enabled,
        resolution: sample_resolution_display(),
        nat_service,
        last_apply: if rule_enabled {
            sample_last_apply_success()
        } else {
            LastApplyDisplay::not_checked()
        },
        nft,
        target_tcp,
        access_control_note: None,
        snat: sample_snat_egress_report(),
    }
}

/// 默认样本：规则无 per-rule snat_ip，全局 masquerade，未触发出口探测。
fn sample_snat_egress_report() -> SnatEgressReport {
    SnatEgressReport {
        plan: nat_common::forward_test::snat_plan(None, "ipv4", "masquerade", "", None),
        nft_snat_to: SnatNftCheck::NoSnatIp,
        system_egress_ip: None,
        route_from_snat: nat_common::forward_test::EgressProbe::Skipped("test".to_string()),
        curl_egress: nat_common::forward_test::EgressProbe::Skipped("test".to_string()),
    }
}

fn conclusion_text(lines: &str) -> &str {
    lines.split("7. 结论").nth(1).unwrap_or(lines)
}

#[test]
fn connectivity_report_active_applied_reachable_concludes_ok() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::Active,
        checked_nft_status(nat_common::forward_test::NftDetectionVerdict::Applied),
        Some(true),
    );
    let lines = render_connectivity_report_lines(&report).join("\n");
    assert!(lines.contains("1. 配置状态"));
    assert!(lines.contains("- nat.service：active"));
    assert!(lines.contains("- 检测结论：已应用"));
    assert!(lines.contains("- 目标 TCP：可达"));
    let conclusion = conclusion_text(&lines);
    assert!(conclusion.contains("✅ 服务端配置、nft 应用和目标连通性看起来正常"));
    assert!(conclusion.contains("ℹ️ 最终入口可用性仍建议"));
    assert!(
        !conclusion.contains("⚠️"),
        "正常结论不应把外部机器测试建议展示为 warning: {conclusion}"
    );
}

#[test]
fn connectivity_report_global_disabled_warns_and_skips_nft_judgement() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let mut report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::NotChecked,
        NftConnectivityStatus::SkippedGlobalDisabled,
        None,
    );
    report.global_enabled = false;
    report.last_apply = LastApplyDisplay::not_checked();
    let lines = render_connectivity_report_lines(&report).join("\n");
    assert!(lines.contains("- 全局转发：disabled"));
    assert!(lines.contains("全局转发已关闭，该规则当前不会生效"));
    assert!(!lines.contains("检测结论：已应用"));
    let conclusion = conclusion_text(&lines);
    assert!(conclusion.contains("⚠️ 全局转发已关闭"));
}

#[test]
fn connectivity_report_udp_applied_uses_info_not_warning_for_external_validation() {
    let rule = sample_testable_rule("93.184.216.34", "udp");
    let report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::Active,
        checked_nft_status(nat_common::forward_test::NftDetectionVerdict::Applied),
        None,
    );
    let lines = render_connectivity_report_lines(&report).join("\n");
    let conclusion = conclusion_text(&lines);
    assert!(conclusion.contains("✅ 服务端配置、nft 应用和目标连通性看起来正常"));
    assert!(conclusion.contains("ℹ️ 最终入口可用性仍建议"));
    assert!(!conclusion.contains("⚠️"));
}

#[test]
fn connectivity_report_unconfirmed_nft_with_reachable_target_does_not_claim_not_applied() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::Active,
        checked_nft_status(nat_common::forward_test::NftDetectionVerdict::Unconfirmed),
        Some(true),
    );
    let lines = render_connectivity_report_lines(&report).join("\n");
    let conclusion = conclusion_text(&lines);
    assert!(conclusion.contains("⚠️ 规则已保存，但 nft 检测器尚未确认应用"));
    assert!(
        !conclusion.contains("nft 尚未确认应用"),
        "Unconfirmed 应归因为检测器未确认，不应判死为未应用: {conclusion}"
    );
}

#[test]
fn connectivity_report_inactive_service_tells_user_to_check_systemctl_status() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::Inactive,
        checked_nft_status(nat_common::forward_test::NftDetectionVerdict::NotApplied),
        None,
    );
    let lines = render_connectivity_report_lines(&report).join("\n");
    assert!(lines.contains("- nat.service：inactive"));
    assert!(
        conclusion_text(&lines).contains("⚠️ nat.service 未运行，请先检查 systemctl status nat")
    );
}

#[test]
fn connectivity_report_target_tcp_unreachable_still_warns() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::Active,
        checked_nft_status(nat_common::forward_test::NftDetectionVerdict::Applied),
        Some(false),
    );
    let lines = render_connectivity_report_lines(&report).join("\n");
    assert!(conclusion_text(&lines).contains("⚠️ 目标不可达"));
}

#[test]
fn connectivity_report_disabled_rule_says_no_nft_generation() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let report = sample_connectivity_report(
        &rule,
        false,
        NatServiceStatus::NotChecked,
        NftConnectivityStatus::SkippedDisabled,
        None,
    );
    let lines = render_connectivity_report_lines(&report).join("\n");
    assert!(lines.contains("- 规则：disabled"));
    assert!(conclusion_text(&lines).contains("⚠️ 规则未启用，不会生成 nft"));
}

#[test]
fn connectivity_report_keeps_h_entry_for_detailed_commands() {
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let report = sample_connectivity_report(
        &rule,
        true,
        NatServiceStatus::Active,
        checked_nft_status(nat_common::forward_test::NftDetectionVerdict::Applied),
        Some(true),
    );
    let lines = render_connectivity_report_lines(&report).join("\n");
    assert!(lines.contains("输入 h 查看详细 curl / nc 示例"));
}

fn sample_testable_rule(target: &str, protocol: &str) -> nat_common::forward_test::TestableRule {
    nat_common::forward_test::TestableRule {
        index: 0,
        id: "r0".to_string(),
        label: format!("demo: 30080 -> {target}:80/{protocol}"),
        r#type: "single".to_string(),
        sport: 30080,
        target: target.to_string(),
        resolved_ip: Some(target.to_string()),
        dport: 80,
        protocol: protocol.to_string(),
        ip_version: "ipv4".to_string(),
    }
}

#[test]
fn external_test_brief_is_short_and_omits_detailed_examples() {
    // 默认外部测试提示只展示 SERVER_IP / 注意事项 / h 提示，不直接列 curl / nc 示例
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let lines = external_test_brief_lines(&rule).join("\n");
    assert!(lines.contains("SERVER_IP:30080"));
    assert!(lines.contains("外部访问测试："));
    assert!(lines.contains("输入 h 查看详细测试命令示例"));
    assert!(
        !lines.contains("curl -v"),
        "brief 不应直接输出 curl 命令: {lines}"
    );
    assert!(
        !lines.contains("nc -vz "),
        "brief 不应直接输出 nc 命令: {lines}"
    );
    assert!(
        !lines.contains("HTTPS/SNI 示例:"),
        "brief 不应输出 HTTPS/SNI 示例: {lines}"
    );
}

#[test]
fn external_test_brief_uses_protocol_hint_for_udp() {
    let rule = sample_testable_rule("93.184.216.34", "udp");
    let lines = external_test_brief_lines(&rule).join("\n");
    assert!(
        lines.contains("protocol=udp") && lines.contains("nc -vzu"),
        "udp brief 应提示 UDP 客户端 / nc -vzu: {lines}"
    );
}

#[test]
fn external_test_detailed_tcp_ip_target_omits_host_header() {
    // 详细命令：TCP + IP 目标，应给出 TCP nc + 普通 HTTP，不要带 Host header / SNI
    let rule = sample_testable_rule("93.184.216.34", "tcp");
    let lines = external_test_detailed_lines(&rule).join("\n");
    assert!(
        lines.contains("TCP 示例: nc -vz SERVER_IP 30080"),
        "应有 TCP 示例: {lines}"
    );
    assert!(
        lines.contains("HTTP 示例: curl -v http://SERVER_IP:30080/"),
        "应有不带 Host 的 HTTP 示例: {lines}"
    );
    assert!(
        !lines.contains("-H \"Host:"),
        "IP 目标不应附 Host header: {lines}"
    );
    assert!(
        !lines.contains("HTTPS/SNI"),
        "IP 目标不应附 SNI 示例: {lines}"
    );
}

#[test]
fn external_test_detailed_tcp_domain_target_includes_host_and_sni() {
    // 域名目标的详细命令应包含 Host header HTTP 示例和 HTTPS/SNI 示例
    let rule = sample_testable_rule("example.com", "tcp");
    let lines = external_test_detailed_lines(&rule).join("\n");
    assert!(
        lines.contains("HTTP 示例:") && lines.contains("-H \"Host: example.com\""),
        "域名目标应附 Host header: {lines}"
    );
    assert!(
        lines.contains("HTTPS/SNI 示例:") && lines.contains("--connect-to example.com:"),
        "域名目标应附 HTTPS/SNI 示例: {lines}"
    );
}

#[test]
fn external_test_detailed_udp_only_shows_udp_block() {
    let rule = sample_testable_rule("example.com", "udp");
    let lines = external_test_detailed_lines(&rule).join("\n");
    assert!(
        lines.contains("UDP 示例: nc -vzu SERVER_IP 30080"),
        "udp 详细应给出 UDP 示例: {lines}"
    );
    assert!(
        !lines.contains("HTTP 示例:"),
        "udp 详细不应输出 HTTP 示例: {lines}"
    );
    assert!(
        !lines.contains("HTTPS/SNI"),
        "udp 详细不应输出 HTTPS/SNI 示例: {lines}"
    );
}

#[test]
fn external_test_detailed_distinguishes_from_geoip_egress_last_good() {
    // 防止用户误以为这些命令和 GeoIP / last-good / egress_control 是同一个功能
    let rule = sample_testable_rule("example.com", "tcp");
    let lines = external_test_detailed_lines(&rule).join("\n");
    assert!(
        lines.contains("与 GeoIP / last-good / egress_control"),
        "详细命令应有功能边界说明: {lines}"
    );
}
