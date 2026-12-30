use super::super::network::format_last_good_status;
use super::super::security::format_combined_policy_status;
use super::super::tests::{menu_src_non_test, sample_single_rule_config};
use super::*;
use nat_common::stats::StatsState;

#[test]
fn show_rules_default_omits_full_policy_block() {
    // 默认页面不应整段重复"组合策略 (access_control + GeoIP + egress + SNAT + MSS)"标题块
    let cfg = sample_single_rule_config("93.184.216.34");
    let stats = StatsState::default();
    let last_good = LastGoodState::default();
    let resolutions = vec![Some("93.184.216.34".to_string())];
    let lines = render_rules_default_lines(&cfg, &resolutions, &stats, &last_good).join("\n");
    assert!(
        !lines.contains("组合策略 (access_control + GeoIP + egress + SNAT + MSS)"),
        "默认页面不应包含完整组合策略详情:\n{lines}"
    );
}

#[test]
fn show_rules_default_omits_full_last_good_block() {
    // 默认页面不应展开"last-good 状态缓存"完整每条规则
    let cfg = sample_single_rule_config("93.184.216.34");
    let stats = StatsState::default();
    let last_good = LastGoodState::default();
    let resolutions = vec![Some("93.184.216.34".to_string())];
    let lines = render_rules_default_lines(&cfg, &resolutions, &stats, &last_good).join("\n");
    assert!(
        !lines.contains("last-good 状态缓存"),
        "默认页面不应包含完整 last-good 标题块:\n{lines}"
    );
    // 默认页面也不应输出"file:"等完整 last-good 详情字段
    assert!(
        !lines.contains("use_last_good_on_dns_failure"),
        "默认页面不应展开 last-good 完整字段:\n{lines}"
    );
}

#[test]
fn show_rules_default_includes_summary_one_liners() {
    // 默认页面必须显示一行组合策略摘要 + 一行 last-good 摘要
    let cfg = sample_single_rule_config("93.184.216.34");
    let stats = StatsState::default();
    let last_good = LastGoodState::default();
    let resolutions = vec![Some("93.184.216.34".to_string())];
    let lines = render_rules_default_lines(&cfg, &resolutions, &stats, &last_good).join("\n");
    assert!(
        lines.contains("全局转发：enabled"),
        "默认页面应显示全局转发状态:\n{lines}"
    );
    assert!(
        lines.contains("组合策略：global=enabled, access_control=off"),
        "默认页面应显示组合策略摘要:\n{lines}"
    );
    assert!(
        lines.contains("GeoIP=") && lines.contains("egress=") && lines.contains("SNAT="),
        "组合策略摘要应包含 GeoIP/egress/SNAT 各项:\n{lines}"
    );
    assert!(
        lines.contains("last-good：") && lines.contains("缓存 0 条"),
        "默认页面应显示 last-good 摘要:\n{lines}"
    );
}

#[test]
fn show_rules_default_warns_when_global_disabled() {
    let mut cfg = sample_single_rule_config("93.184.216.34");
    cfg.global.enabled = false;
    let stats = StatsState::default();
    let last_good = LastGoodState::default();
    let resolutions = vec![Some("93.184.216.34".to_string())];
    let lines = render_rules_default_lines(&cfg, &resolutions, &stats, &last_good).join("\n");
    assert!(lines.contains("全局转发：disabled"));
    assert!(lines.contains("当前不会生成转发规则。规则配置仍保留。"));
}

#[test]
fn show_rules_default_per_rule_includes_core_fields() {
    // 每条规则默认行应包含 index / 状态 / type / sport / target / resolved / dport / protocol / ip_version
    let cfg = sample_single_rule_config("93.184.216.34");
    let stats = StatsState::default();
    let last_good = LastGoodState::default();
    let resolutions = vec![Some("93.184.216.34".to_string())];
    let lines = render_rules_default_lines(&cfg, &resolutions, &stats, &last_good).join("\n");
    assert!(lines.contains("1) [启用]"), "缺少编号/状态前缀: {lines}");
    assert!(lines.contains("type=single"), "缺少 type=single: {lines}");
    assert!(lines.contains("sport=30080"), "缺少 sport: {lines}");
    assert!(
        lines.contains("target=93.184.216.34"),
        "缺少 target: {lines}"
    );
    assert!(
        lines.contains("(resolved=93.184.216.34)"),
        "缺少 resolved 字段: {lines}"
    );
    assert!(lines.contains("dport=80"), "缺少 dport: {lines}");
    assert!(lines.contains("protocol=tcp"), "缺少 protocol: {lines}");
    assert!(
        lines.contains("ip_version=ipv4"),
        "缺少 ip_version: {lines}"
    );
    assert!(
        lines.contains("access_control=off"),
        "缺少 access_control 状态: {lines}"
    );
}

#[test]
fn quota_after_disabled_rule_uses_enabled_sequence_in_menu() {
    let mut cfg = sample_single_rule_config("192.0.2.10");
    let mut first = cfg.rules[0].clone();
    first.set_enabled(false);
    cfg.rules.insert(0, first);
    for rule in &mut cfg.rules {
        rule.set_quota_enabled(true);
        rule.set_quota_bytes(100);
    }
    let mut stats = StatsState::default();
    stats.per_rule_monthly_bytes.insert("r0".into(), 31);
    let lines = render_rules_default_lines(&cfg, &[], &stats, &LastGoodState::default());
    let quota_lines: Vec<_> = lines.iter().filter(|s| s.contains("quota=")).collect();
    assert!(
        quota_lines[0].contains("quota=-/100 B monthly"),
        "{lines:?}"
    );
    assert!(
        quota_lines[1].contains("quota=31 B/100 B monthly"),
        "{lines:?}"
    );
}

#[test]
fn show_rules_default_shows_quota_brief_when_enabled() {
    // quota 启用时每条规则应显示简要 used/limit；未启用时显示 quota=off
    let mut cfg = sample_single_rule_config("93.184.216.34");
    if let NftCell::Single {
        quota_enabled,
        quota_bytes,
        ..
    } = &mut cfg.rules[0]
    {
        *quota_enabled = true;
        *quota_bytes = 10 * 1024 * 1024 * 1024;
    }
    let mut stats = StatsState::default();
    stats
        .per_rule_monthly_bytes
        .insert("r0".to_string(), 5 * 1024 * 1024 * 1024);
    let last_good = LastGoodState::default();
    let resolutions = vec![Some("93.184.216.34".to_string())];
    let lines = render_rules_default_lines(&cfg, &resolutions, &stats, &last_good).join("\n");
    assert!(
        lines.contains("quota=") && lines.contains("/10.00 GB"),
        "应显示 quota used/limit: {lines}"
    );
}

#[test]
fn show_rules_default_marks_egress_when_enabled() {
    // egress_control 启用时每条规则应附带 egress=allowed/blocked
    let mut cfg = sample_single_rule_config("93.184.216.34");
    cfg.egress_control = nat_common::EgressControlConfig {
        enabled: true,
        mode: "allow".to_string(),
        allowed_target_cidrs: vec!["10.0.0.0/8".to_string()],
        comment: None,
    };
    let stats = StatsState::default();
    let last_good = LastGoodState::default();
    let resolutions = vec![Some("93.184.216.34".to_string())];
    let lines = render_rules_default_lines(&cfg, &resolutions, &stats, &last_good).join("\n");
    assert!(
        lines.contains("egress=blocked"),
        "公网 IP 不在 10.0.0.0/8 时应显示 egress=blocked: {lines}"
    );
}

#[test]
fn combined_policy_summary_is_single_line() {
    let cfg = sample_single_rule_config("93.184.216.34");
    let line = combined_policy_summary(&cfg);
    assert_eq!(line.lines().count(), 1, "组合策略摘要必须是单行: {line}");
    assert!(line.contains("access_control="));
    assert!(line.contains("MSS="));
}

#[test]
fn last_good_summary_is_single_line() {
    let cfg = sample_single_rule_config("93.184.216.34");
    let state = LastGoodState::default();
    let line = last_good_summary(&cfg, &state);
    assert_eq!(line.lines().count(), 1, "last-good 摘要必须是单行: {line}");
    assert!(line.contains("缓存"));
    assert!(line.contains("最近成功"));
}

#[test]
fn combined_policy_details_still_available_via_format_combined_policy_status() {
    // 入口仍保留：format_combined_policy_status 返回的完整内容应包含 SNAT / MSS 等子项
    let cfg = sample_single_rule_config("93.184.216.34");
    let detail = format_combined_policy_status(&cfg).join("\n");
    assert!(detail.contains("组合策略 (access_control + GeoIP + egress + SNAT + MSS)"));
    assert!(detail.contains("最终来源策略") || detail.contains("允许 = "));
    assert!(detail.contains("SNAT"));
    assert!(detail.contains("MSS clamp"));
}

#[test]
fn last_good_details_still_available_via_format_last_good_status() {
    // 入口仍保留：format_last_good_status 返回的完整内容应包含 file / 规则缓存数量 等字段
    let cfg = sample_single_rule_config("93.184.216.34");
    let detail = format_last_good_status(&cfg).join("\n");
    assert!(detail.contains("last-good 状态缓存"));
    assert!(detail.contains("enabled:") && detail.contains("use_last_good_on_dns_failure"));
    assert!(detail.contains("file:"));
    assert!(detail.contains("规则缓存数量"));
}

#[test]
fn show_rules_page_advertises_only_d_and_enter() {
    // v0.5.x 起：提示文案只展示 d 与 Enter，不再宣传 l / p 入口
    let src = menu_src_non_test();
    assert!(
        src.contains("提示：输入 d 查看详细诊断 / 按 Enter 返回主菜单"),
        "show_rules 提示文案应仅包含 d 与 Enter"
    );
    // 旧文案：提示行不应同时罗列 l / p
    assert!(
        !src.contains("l 查看 last-good 详情"),
        "show_rules 提示文案不应再展示 l 入口"
    );
    assert!(
        !src.contains("p 查看组合策略详情"),
        "show_rules 提示文案不应再展示 p 入口"
    );
}

#[test]
fn default_rules_summaries_still_render_after_simplification() {
    // 入口简化不应回归默认页面：每条规则两行 + 一行组合策略摘要 + 一行 last-good 摘要仍要存在。
    let cfg = sample_single_rule_config("93.184.216.34");
    let stats = StatsState::default();
    let last_good = LastGoodState::default();
    let resolutions = vec![Some("93.184.216.34".to_string())];
    let lines = render_rules_default_lines(&cfg, &resolutions, &stats, &last_good).join("\n");
    assert!(lines.contains("1) [启用] type=single"));
    assert!(lines.contains("组合策略：global=enabled, access_control="));
    assert!(lines.contains("last-good：") && lines.contains("缓存 0 条"));
}
