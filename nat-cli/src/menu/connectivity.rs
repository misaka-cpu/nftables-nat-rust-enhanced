//! 转发连通性检测、诊断报告和外部测试提示。

use nat_common::audit;
use nat_common::last_good::LastGoodState;
use nat_common::{
    NftCell, TomlConfig, format_cli_time_from_rfc3339_with, format_cli_time_with, forward_test,
};
use std::io;
use std::process::Command;

use super::{
    clear_screen, enabled_label, load_toml_config, prompt, prompt_index, wait_enter_to_return,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NatServiceStatus {
    Active,
    Inactive,
    Failed,
    Unknown,
    NotChecked,
}

impl NatServiceStatus {
    fn label(self) -> &'static str {
        match self {
            NatServiceStatus::Active => "active",
            NatServiceStatus::Inactive => "inactive",
            NatServiceStatus::Failed => "failed",
            NatServiceStatus::Unknown => "unknown",
            NatServiceStatus::NotChecked => "未检查",
        }
    }

    fn is_active(self) -> bool {
        matches!(self, NatServiceStatus::Active)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LastApplyState {
    Success,
    Fail,
    Unknown,
    NotChecked,
}

impl LastApplyState {
    fn label(self) -> &'static str {
        match self {
            LastApplyState::Success => "success",
            LastApplyState::Fail => "fail",
            LastApplyState::Unknown => "unknown",
            LastApplyState::NotChecked => "未检查",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LastApplyDisplay {
    pub state: LastApplyState,
    pub time_label: Option<String>,
}

impl LastApplyDisplay {
    fn not_checked() -> Self {
        Self {
            state: LastApplyState::NotChecked,
            time_label: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeState {
    Found,
    Missing,
    NotApplicable,
}

impl ProbeState {
    fn label(self) -> &'static str {
        match self {
            ProbeState::Found => "已找到",
            ProbeState::Missing => "未找到",
            ProbeState::NotApplicable => "不适用",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NftConnectivityStatus {
    Checked {
        self_nat: ProbeState,
        self_filter: ProbeState,
        verdict: nat_common::forward_test::NftDetectionVerdict,
        counters: Option<nat_common::forward_test::RuleTestCounters>,
        counter_warning: Option<String>,
    },
    Unconfirmed {
        reason: String,
    },
    SkippedGlobalDisabled,
    SkippedDisabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleResolutionDisplay {
    pub target_kind: String,
    pub resolved_ip_label: String,
    pub last_good_label: String,
    pub notes: Vec<String>,
}

/// v0.8.10：per-rule snat_ip 在 nft POSTROUTING 中的存在性检查结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SnatNftCheck {
    /// 规则未配置 snat_ip，走全局默认 SNAT，无需检查 `snat to <ip>`。
    NoSnatIp,
    /// nft 中找到 `snat to <ip>`。
    Found(String),
    /// 配置了 snat_ip 但 nft 中没有对应 `snat to <ip>`（可能未重新 apply）。
    Missing(String),
    /// 配置了 snat_ip，但 nft ruleset 不可读 / 解析失败，无法判定。
    Unknown(String),
}

/// v0.8.10：SNAT 出口 + 本机出站诊断。
#[derive(Debug, Clone)]
pub(crate) struct SnatEgressReport {
    pub plan: forward_test::SnatPlan,
    pub nft_snat_to: SnatNftCheck,
    /// 系统默认出口 IP（`ip route get 1.1.1.1` 的 src）；None 表示无法确定。
    pub system_egress_ip: Option<String>,
    /// `ip route get 1.1.1.1 from <snat_ip>` 结果。
    pub route_from_snat: forward_test::EgressProbe,
    /// `curl -4 --interface <snat_ip> https://api.ipify.org` 结果。
    pub curl_egress: forward_test::EgressProbe,
}

#[derive(Debug, Clone)]
pub(crate) struct ConnectivityReport<'a> {
    pub rule: &'a forward_test::TestableRule,
    pub global_enabled: bool,
    pub rule_enabled: bool,
    pub resolution: RuleResolutionDisplay,
    pub nat_service: NatServiceStatus,
    pub last_apply: LastApplyDisplay,
    pub nft: NftConnectivityStatus,
    pub target_tcp: Option<bool>,
    pub access_control_note: Option<String>,
    pub snat: SnatEgressReport,
}

pub(super) fn test_forward_interactive(path: &str) -> Result<(), io::Error> {
    let config = load_toml_config(path)?;
    let rules: Vec<_> = config
        .rules
        .iter()
        .enumerate()
        .filter_map(|(index, rule)| forward_test::rule_to_testable_rule(index, rule))
        .collect();
    if rules.is_empty() {
        println!("当前没有可测试的转发规则");
        wait_enter_to_return()?;
        return Ok(());
    }
    for rule in &rules {
        let enabled = config
            .rules
            .get(rule.index)
            .map(NftCell::enabled)
            .unwrap_or(false);
        println!(
            "{}) [{}] {}",
            rule.index + 1,
            if enabled { "enabled" } else { "disabled" },
            rule.label
        );
    }
    let rule = loop {
        let Some(index) = prompt_index("请选择要测试的规则编号: ", config.rules.len())?
        else {
            return Ok(());
        };
        if let Some(rule) = rules.iter().find(|rule| rule.index == index) {
            break rule;
        }
        println!("该编号不在可测试列表中，请重新输入。");
    };
    test_forward_rule(&config, rule)
}

pub(super) fn test_forward_rule(
    config: &TomlConfig,
    rule: &forward_test::TestableRule,
) -> Result<(), io::Error> {
    let rule_enabled = config
        .rules
        .get(rule.index)
        .map(NftCell::enabled)
        .unwrap_or(false);
    let last_good_state = LastGoodState::load(&config.last_good.file);
    let resolution = build_rule_resolution_display(config, rule, &last_good_state);
    let global_enabled = config.global.enabled;
    let rule_snat_ip = config
        .rules
        .get(rule.index)
        .and_then(NftCell::snat_ip)
        .map(str::to_string);
    let (nat_service, last_apply, nft, target_tcp, snat) = if !global_enabled {
        (
            NatServiceStatus::NotChecked,
            LastApplyDisplay::not_checked(),
            NftConnectivityStatus::SkippedGlobalDisabled,
            None,
            build_snat_egress_report(config, rule, rule_snat_ip.as_deref(), None, false),
        )
    } else if rule_enabled {
        let nat_service = read_nat_service_status();
        let last_apply = read_last_apply_display(config);
        let nft = read_nft_connectivity_status(
            rule,
            nat_service.is_active(),
            last_apply.state == LastApplyState::Success,
        );
        let target_tcp = forward_test::tcp_connect_target(rule, std::time::Duration::from_secs(3));
        let nft_json = read_nft_json_ruleset().ok();
        let snat = build_snat_egress_report(
            config,
            rule,
            rule_snat_ip.as_deref(),
            nft_json.as_deref(),
            true,
        );
        (nat_service, last_apply, nft, target_tcp, snat)
    } else {
        (
            NatServiceStatus::NotChecked,
            LastApplyDisplay::not_checked(),
            NftConnectivityStatus::SkippedDisabled,
            None,
            build_snat_egress_report(config, rule, rule_snat_ip.as_deref(), None, false),
        )
    };
    let report = ConnectivityReport {
        rule,
        global_enabled,
        rule_enabled,
        resolution,
        nat_service,
        last_apply,
        nft,
        target_tcp,
        access_control_note: forward_test::access_control_note(&config.access_control),
        snat,
    };
    for line in render_connectivity_report_lines(&report) {
        println!("{line}");
    }

    let choice = prompt("> ")?;
    if matches!(choice.trim(), "h" | "H") {
        println!();
        for line in external_test_detailed_lines(rule) {
            println!("{line}");
        }
        wait_enter_to_return()?;
    } else {
        clear_screen();
    }
    Ok(())
}

fn build_rule_resolution_display(
    config: &TomlConfig,
    rule: &forward_test::TestableRule,
    last_good_state: &LastGoodState,
) -> RuleResolutionDisplay {
    let target_is_ip = rule.target.parse::<std::net::IpAddr>().is_ok();
    let target_kind = if target_is_ip { "IP" } else { "domain" }.to_string();
    let resolved_ip_label = rule.resolved_ip.as_deref().unwrap_or("none").to_string();
    let cached = last_good_state.lookup(&rule.id);
    let mut notes = Vec::new();
    let last_good_label = match (target_is_ip, rule.resolved_ip.as_deref(), cached) {
        (true, Some(_), _) => "none (IP target)".to_string(),
        (false, Some(ip), Some(cached)) if ip == cached.last_good_ip => {
            notes.push(format!(
                "last-good 上次成功解析时间：{}",
                format_cli_time_with(cached.last_resolved_at, &config.ui)
            ));
            "live DNS (与 last-good 缓存一致)".to_string()
        }
        (false, Some(_), Some(cached)) => {
            notes.push(format!("last-good 缓存旧 IP：{}", cached.last_good_ip));
            notes.push(format!(
                "last-good 上次成功解析时间：{}",
                format_cli_time_with(cached.last_resolved_at, &config.ui)
            ));
            "live DNS".to_string()
        }
        (false, Some(_), None) => "live DNS".to_string(),
        (false, None, Some(cached)) if config.last_good.enabled => {
            notes.push(format!(
                "last-good 上次成功解析时间：{}",
                format_cli_time_with(cached.last_resolved_at, &config.ui)
            ));
            notes.push(format!(
                "last-good egress_control 判断：{}",
                if cached.egress_allowed {
                    "allowed"
                } else {
                    "blocked"
                }
            ));
            format!("last-good ({})", cached.last_good_ip)
        }
        (false, None, Some(_)) => "none (last-good disabled)".to_string(),
        (false, None, None) => "none".to_string(),
        (true, None, _) => "none".to_string(),
    };
    if config.egress_control.enabled
        && let Some(ip) = rule.resolved_ip.as_deref()
    {
        notes.push(format!(
            "live IP egress_control 判断：{}",
            if config.egress_control.allows_ip(ip) {
                "allowed"
            } else {
                "blocked"
            }
        ));
    }
    RuleResolutionDisplay {
        target_kind,
        resolved_ip_label,
        last_good_label,
        notes,
    }
}

fn read_nat_service_status() -> NatServiceStatus {
    match Command::new("systemctl")
        .arg("is-active")
        .arg("nat")
        .output()
    {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            match stdout.trim() {
                "active" => NatServiceStatus::Active,
                "inactive" => NatServiceStatus::Inactive,
                "failed" => NatServiceStatus::Failed,
                _ if output.status.success() => NatServiceStatus::Active,
                _ => NatServiceStatus::Unknown,
            }
        }
        Err(_) => NatServiceStatus::Unknown,
    }
}

fn read_last_apply_display(config: &TomlConfig) -> LastApplyDisplay {
    match audit::last_apply_event(&config.audit.file, 200) {
        Some((action, time)) => {
            let state = match action.as_str() {
                "apply.success" => LastApplyState::Success,
                "apply.fail" => LastApplyState::Fail,
                _ => LastApplyState::Unknown,
            };
            let time_label = if time.is_empty() {
                None
            } else {
                Some(format_cli_time_from_rfc3339_with(&time, &config.ui))
            };
            LastApplyDisplay { state, time_label }
        }
        None => LastApplyDisplay {
            state: LastApplyState::Unknown,
            time_label: None,
        },
    }
}

fn read_nft_connectivity_status(
    rule: &forward_test::TestableRule,
    nat_active: bool,
    last_apply_success: bool,
) -> NftConnectivityStatus {
    let json = match read_nft_json_ruleset() {
        Ok(json) => json,
        Err(e) => {
            return NftConnectivityStatus::Unconfirmed {
                reason: format!("读取 nft ruleset 失败：{e}"),
            };
        }
    };
    let presence = match forward_test::detect_rule_in_nft_json(&json, &rule.id) {
        Ok(presence) => presence,
        Err(e) => {
            return NftConnectivityStatus::Unconfirmed {
                reason: format!("nft 规则检测失败：{e}"),
            };
        }
    };
    let counters = match forward_test::parse_rule_counters(&json, &rule.id) {
        Ok(counters) => (Some(counters), None),
        Err(e) => (None, Some(format!("读取 nft counter 失败：{e}"))),
    };
    let shape = forward_test::detect_rule_shape(rule);
    let verdict = forward_test::classify_nft_presence_with_shape(
        &presence,
        rule.ip_version.as_str(),
        rule.protocol.as_str(),
        shape,
        nat_active,
        last_apply_success,
    );
    let (self_nat, self_filter) = summarize_nft_probe_states(rule, &presence, shape);
    NftConnectivityStatus::Checked {
        self_nat,
        self_filter,
        verdict,
        counters: counters.0,
        counter_warning: counters.1,
    }
}

/// v0.8.10：构建 SNAT 出口 + 本机出站诊断。
///
/// `do_probes` 为 false（规则未启用 / 全局转发关闭）时只计算纯配置层 SnatPlan，
/// 不执行任何 `ip route get` / `curl` 系统命令；snat_ip 的 nft 存在性也标记为跳过。
fn build_snat_egress_report(
    config: &TomlConfig,
    rule: &forward_test::TestableRule,
    rule_snat_ip: Option<&str>,
    nft_json: Option<&str>,
    do_probes: bool,
) -> SnatEgressReport {
    let legacy_env_ip = std::env::var("nat_local_ip").ok();
    let plan = forward_test::snat_plan(
        rule_snat_ip,
        rule.ip_version.as_str(),
        &config.snat.mode.to_string(),
        &config.snat.fixed_source_ip,
        legacy_env_ip.as_deref(),
    );
    let nft_snat_to = match (rule_snat_ip, nft_json) {
        (None, _) => SnatNftCheck::NoSnatIp,
        (Some(ip), Some(json)) => {
            if forward_test::nft_json_contains_snat_to(json, ip) {
                SnatNftCheck::Found(ip.to_string())
            } else {
                SnatNftCheck::Missing(ip.to_string())
            }
        }
        // 配了 snat_ip 但拿不到 nft ruleset（规则未生效 / 读取失败）：不下定论。
        (Some(ip), None) => SnatNftCheck::Unknown(ip.to_string()),
    };
    if !do_probes {
        return SnatEgressReport {
            plan,
            nft_snat_to,
            system_egress_ip: None,
            route_from_snat: forward_test::EgressProbe::Skipped(
                "规则未生效，跳过出口探测".to_string(),
            ),
            curl_egress: forward_test::EgressProbe::Skipped("规则未生效，跳过出口探测".to_string()),
        };
    }
    let system_egress_ip = run_ip_route_get_src("1.1.1.1", None);
    let (route_from_snat, curl_egress) = match rule_snat_ip {
        Some(ip) => (probe_route_from_snat(ip), probe_curl_egress(ip)),
        None => (
            forward_test::EgressProbe::Skipped("规则未配置 snat_ip，使用全局默认出口".to_string()),
            forward_test::EgressProbe::Skipped(
                "规则未配置 snat_ip，不做 --interface 出站测试".to_string(),
            ),
        ),
    };
    SnatEgressReport {
        plan,
        nft_snat_to,
        system_egress_ip,
        route_from_snat,
        curl_egress,
    }
}

/// 执行 `ip route get <dest> [from <src>]` 并解析 `src`；命令缺失/失败返回 None。
/// 只读，不修改任何路由 / 规则。
fn run_ip_route_get_src(dest: &str, from: Option<&str>) -> Option<String> {
    let mut cmd = Command::new("ip");
    cmd.arg("route").arg("get").arg(dest);
    if let Some(src) = from {
        cmd.arg("from").arg(src);
    }
    let output = cmd.output().ok()?;
    if !output.status.success() {
        return None;
    }
    forward_test::parse_route_get_src(&String::from_utf8_lossy(&output.stdout))
}

/// 探测 `ip -4 route get 1.1.1.1 from <snat_ip>`：成功为 ok，失败为软告警（不 panic、不改路由）。
fn probe_route_from_snat(snat_ip: &str) -> forward_test::EgressProbe {
    match Command::new("ip")
        .arg("-4")
        .arg("route")
        .arg("get")
        .arg("1.1.1.1")
        .arg("from")
        .arg(snat_ip)
        .output()
    {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            match forward_test::parse_route_get_src(&text) {
                Some(src) => {
                    forward_test::EgressProbe::Ok(format!("from {snat_ip} 可路由（src {src}）"))
                }
                None => forward_test::EgressProbe::Ok(format!("from {snat_ip} 可路由")),
            }
        }
        Ok(output) => {
            let err = String::from_utf8_lossy(&output.stderr);
            forward_test::EgressProbe::Warn(format!(
                "ip route get from {snat_ip} 失败：{}",
                err.trim()
            ))
        }
        Err(e) => forward_test::EgressProbe::Warn(format!("ip 命令不可用：{e}")),
    }
}

/// 用 snat_ip 作为出站源做出口 IP 测试。失败一律 Warn，不视为硬错误，也不改任何配置/路由。
fn probe_curl_egress(snat_ip: &str) -> forward_test::EgressProbe {
    match Command::new("curl")
        .arg("-4")
        .arg("--interface")
        .arg(snat_ip)
        .arg("--max-time")
        .arg("5")
        .arg("-s")
        .arg("https://api.ipify.org")
        .output()
    {
        Ok(output) if output.status.success() => {
            let body = String::from_utf8_lossy(&output.stdout);
            match forward_test::parse_curl_egress_ip(&body) {
                Some(ip) if ip == snat_ip => {
                    forward_test::EgressProbe::Ok(format!("observed ip = {ip}（与 snat_ip 一致）"))
                }
                Some(ip) => forward_test::EgressProbe::Warn(format!(
                    "observed ip = {ip}，与 snat_ip {snat_ip} 不一致"
                )),
                None => forward_test::EgressProbe::Warn("curl 返回内容无法解析为 IP".to_string()),
            }
        }
        Ok(output) => forward_test::EgressProbe::Warn(format!(
            "curl --interface {snat_ip} 失败（exit {:?}）",
            output.status.code()
        )),
        Err(_) => {
            forward_test::EgressProbe::Warn("curl 不可用或无法执行，跳过出口 IP 测试".to_string())
        }
    }
}

fn summarize_nft_probe_states(
    rule: &forward_test::TestableRule,
    presence: &forward_test::NftRulePresence,
    shape: forward_test::NftRuleShape,
) -> (ProbeState, ProbeState) {
    let nat_found = presence.nat_rule_v4_found || presence.nat_rule_v6_found;
    let self_nat = if nat_found {
        ProbeState::Found
    } else {
        ProbeState::Missing
    };
    if matches!(shape, forward_test::NftRuleShape::Redirect) {
        return (self_nat, ProbeState::NotApplicable);
    }
    let need_v4 = matches!(rule.ip_version.as_str(), "ipv4" | "all");
    let need_v6 = matches!(rule.ip_version.as_str(), "ipv6" | "all");
    let filter_found = (need_v4 && (presence.forward_out_v4_found || presence.forward_in_v4_found))
        || (need_v6 && (presence.forward_out_v6_found || presence.forward_in_v6_found));
    let self_filter = if filter_found {
        ProbeState::Found
    } else {
        ProbeState::Missing
    };
    (self_nat, self_filter)
}

pub(crate) fn render_connectivity_report_lines(report: &ConnectivityReport<'_>) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("====================================".to_string());
    lines.push("转发规则连通性测试".to_string());
    lines.push("====================================".to_string());
    lines.push(String::new());

    lines.push("1. 配置状态".to_string());
    lines.push(format!(
        "- 全局转发：{}",
        enabled_label(report.global_enabled)
    ));
    lines.push(format!(
        "- 规则：{}",
        if report.rule_enabled {
            "enabled"
        } else {
            "disabled"
        }
    ));
    lines.push("- 配置文件：已保存".to_string());
    lines.push(format!(
        "- 入口：{} / {} / {}",
        report.rule.sport, report.rule.protocol, report.rule.ip_version
    ));
    lines.push(format!(
        "- 目标：{} {}:{}",
        report.resolution.target_kind, report.rule.target, report.rule.dport
    ));
    lines.push(format!(
        "- resolved_ip：{}",
        report.resolution.resolved_ip_label
    ));
    lines.push(format!(
        "- last-good：{}",
        report.resolution.last_good_label
    ));
    for note in &report.resolution.notes {
        lines.push(format!("- {note}"));
    }
    if !report.rule_enabled {
        lines.push("- 提示：规则未启用，不会生成 nft。".to_string());
    }
    if !report.global_enabled {
        lines.push("- 提示：全局转发已关闭，该规则当前不会生效。".to_string());
    }
    if let Some(note) = &report.access_control_note {
        lines.push(format!("- access_control：{note}"));
    }
    lines.push(String::new());

    lines.push("2. 服务状态".to_string());
    lines.push(format!("- nat.service：{}", report.nat_service.label()));
    lines.push(format!("- 最近 apply：{}", report.last_apply.state.label()));
    lines.push(format!(
        "- 最近 apply 时间：{}",
        report.last_apply.time_label.as_deref().unwrap_or("unknown")
    ));
    match report.nat_service {
        NatServiceStatus::Inactive => {
            lines.push("- 提示：nat.service 未运行，请先检查 systemctl status nat。".to_string());
        }
        NatServiceStatus::Failed => {
            lines.push(
                "- 提示：nat.service 状态为 failed，请先检查 systemctl status nat。".to_string(),
            );
        }
        _ => {}
    }
    lines.push(String::new());

    lines.push("3. nft 应用状态".to_string());
    match &report.nft {
        NftConnectivityStatus::Checked {
            self_nat,
            self_filter,
            verdict,
            counters,
            counter_warning,
        } => {
            lines.push(format!("- self-nat：{}", self_nat.label()));
            lines.push(format!("- self-filter：{}", self_filter.label()));
            lines.push(format!("- 检测结论：{}", verdict.label()));
            if let Some(counters) = counters {
                lines.push(format!(
                    "- baseline counters：nat-rule={}B, out={}B, in={}B",
                    counters.nat_rule.bytes, counters.out.bytes, counters.r#in.bytes
                ));
            }
            if let Some(warning) = counter_warning {
                lines.push(format!("- counter：{warning}"));
            }
            if matches!(verdict, forward_test::NftDetectionVerdict::Unconfirmed) {
                lines
                    .push("- 说明：检测器未确认当前规则，不等同于已经判定规则未应用。".to_string());
            }
        }
        NftConnectivityStatus::Unconfirmed { reason } => {
            lines.push("- self-nat：未确认".to_string());
            lines.push("- self-filter：未确认".to_string());
            lines.push("- 检测结论：未确认".to_string());
            lines.push(format!("- 说明：{reason}"));
        }
        NftConnectivityStatus::SkippedGlobalDisabled => {
            lines.push("- self-nat：未检查".to_string());
            lines.push("- self-filter：未检查".to_string());
            lines.push("- 检测结论：全局转发已关闭，该规则当前不会生效".to_string());
        }
        NftConnectivityStatus::SkippedDisabled => {
            lines.push("- self-nat：未找到".to_string());
            lines.push("- self-filter：未找到".to_string());
            lines.push("- 检测结论：规则未启用，不会生成 nft".to_string());
        }
    }
    lines.push(String::new());

    lines.extend(render_snat_egress_section(&report.snat));

    lines.push("5. 目标连通性".to_string());
    lines.push(format!(
        "- 目标 TCP：{}",
        target_tcp_label(report.rule, report.target_tcp)
    ));
    lines.push(format!("- 目标 UDP：{}", target_udp_label(report.rule)));
    lines.push(String::new());

    lines.push("6. 外部访问测试".to_string());
    if report.global_enabled && report.rule_enabled {
        lines.push(format!(
            "- 请在另一台机器访问 SERVER_IP:{}",
            report.rule.sport
        ));
        lines.push(format!(
            "- 本机 curl 127.0.0.1:{} 通常不能完整验证 DNAT PREROUTING。",
            report.rule.sport
        ));
        lines.push("- 输入 h 查看详细 curl / nc 示例，按 Enter 返回。".to_string());
    } else if !report.global_enabled {
        lines.push("- 全局转发已关闭，外部访问不会命中本项目转发规则。".to_string());
    } else {
        lines.push("- 规则未启用，外部访问不会命中本项目 nft 规则。".to_string());
    }
    lines.push(String::new());

    lines.push("7. 结论".to_string());
    let mut conclusion = connectivity_conclusion_lines(
        report.rule,
        report.global_enabled,
        report.rule_enabled,
        report.nat_service,
        report.last_apply.state,
        &report.nft,
        report.target_tcp,
    );
    if let SnatNftCheck::Missing(ip) = &report.snat.nft_snat_to {
        conclusion.push(format!(
            "- ⚠️ 已配置 per-rule snat_ip={ip}，但 nft 中未发现 snat to {ip}，请确认已重新 apply。"
        ));
    }
    lines.extend(conclusion);
    lines
}

/// 渲染「4. SNAT 出口诊断」段：展示 SNAT 模式 / snat_ip / POSTROUTING 动作 / nft 中
/// `snat to <ip>` 存在性 / 本机默认出口 / route from snat_ip / curl --interface 出口测试。
/// 所有探测失败均为软告警，且明确本机侧诊断不替代公网外部入口测试。
fn render_snat_egress_section(snat: &SnatEgressReport) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("4. SNAT 出口诊断".to_string());
    lines.push(format!("- snat 模式：{}", snat.plan.mode_label));
    lines.push(format!(
        "- snat_ip：{}",
        snat.plan.per_rule_snat_ip.as_deref().unwrap_or("default")
    ));
    lines.push(format!(
        "- POSTROUTING 动作：{}",
        snat.plan.postrouting_action
    ));
    for note in &snat.plan.notes {
        lines.push(format!("- 说明：{note}"));
    }
    match &snat.nft_snat_to {
        SnatNftCheck::NoSnatIp => {
            lines.push(
                "- nft snat to <ip>：不适用（规则未配置 snat_ip，走全局默认 SNAT）".to_string(),
            );
        }
        SnatNftCheck::Found(ip) => {
            lines.push(format!("- nft snat to {ip}：found"));
        }
        SnatNftCheck::Missing(ip) => {
            lines.push(format!(
                "- nft snat to {ip}：not found（可能尚未重新 apply）"
            ));
        }
        SnatNftCheck::Unknown(ip) => {
            lines.push(format!(
                "- nft snat to {ip}：unable to parse（nft ruleset 不可读）"
            ));
        }
    }
    lines.push(format!(
        "- 系统默认出口 IP：{}",
        snat.system_egress_ip.as_deref().unwrap_or("unknown")
    ));
    lines.push(format!(
        "- route from snat_ip：{}",
        snat.route_from_snat.label()
    ));
    lines.push(format!(
        "- curl --interface snat_ip：{}",
        snat.curl_egress.label()
    ));
    lines.push("- 提示：以上为本机侧诊断，不能替代从公网外部发起的真实入口访问测试。".to_string());
    lines.push(String::new());
    lines
}

fn target_tcp_label(rule: &forward_test::TestableRule, target_tcp: Option<bool>) -> &'static str {
    if rule.protocol == "udp" {
        return "不适用";
    }
    match target_tcp {
        Some(true) => "可达",
        Some(false) => "不可达",
        None => "不适用",
    }
}

fn target_udp_label(rule: &forward_test::TestableRule) -> &'static str {
    match rule.protocol.as_str() {
        "udp" | "all" => "需业务客户端验证",
        _ => "不适用",
    }
}

pub(crate) fn connectivity_conclusion_lines(
    rule: &forward_test::TestableRule,
    global_enabled: bool,
    rule_enabled: bool,
    nat_service: NatServiceStatus,
    last_apply: LastApplyState,
    nft: &NftConnectivityStatus,
    target_tcp: Option<bool>,
) -> Vec<String> {
    let mut lines = Vec::new();
    if !global_enabled {
        lines.push("- ⚠️ 全局转发已关闭，该规则当前不会生效。".to_string());
        return lines;
    }
    if !rule_enabled {
        lines.push("- ⚠️ 规则未启用，不会生成 nft。".to_string());
        return lines;
    }
    match nat_service {
        NatServiceStatus::Inactive | NatServiceStatus::Failed | NatServiceStatus::Unknown => {
            lines.push("- ⚠️ nat.service 未运行，请先检查 systemctl status nat。".to_string());
            return lines;
        }
        NatServiceStatus::Active => {}
        NatServiceStatus::NotChecked => {
            lines.push("- ⚠️ nat.service 未检查。".to_string());
            return lines;
        }
    }
    match last_apply {
        LastApplyState::Success => {}
        LastApplyState::Fail => {
            lines.push("- ⚠️ 最近 apply 失败，请检查 nat.service 日志。".to_string());
            return lines;
        }
        LastApplyState::Unknown => {
            lines.push("- ⚠️ 最近 apply 状态未知，请结合 nat.service 日志确认。".to_string());
            return lines;
        }
        LastApplyState::NotChecked => {
            lines.push("- ⚠️ 最近 apply 未检查。".to_string());
            return lines;
        }
    }
    if target_tcp == Some(false) {
        lines.push("- ⚠️ 目标不可达，请检查目标 IP/端口、防火墙、目标服务。".to_string());
        return lines;
    }
    match nft {
        NftConnectivityStatus::Checked { verdict, .. } => match verdict {
            forward_test::NftDetectionVerdict::Applied
            | forward_test::NftDetectionVerdict::AppliedRedirect => {
                if target_tcp_ok_for_conclusion(rule, target_tcp) {
                    lines.push("- ✅ 服务端配置、nft 应用和目标连通性看起来正常".to_string());
                    lines.push(format!(
                        "- ℹ️ 最终入口可用性仍建议从另一台外部机器访问 SERVER_IP:{} 验证",
                        rule.sport
                    ));
                } else {
                    lines
                        .push("- ⚠️ 目标 TCP 连通性未确认，请检查解析结果或目标服务。".to_string());
                }
            }
            forward_test::NftDetectionVerdict::Partial => {
                lines.push("- ⚠️ 规则已保存，但 nft 只部分匹配。".to_string());
            }
            forward_test::NftDetectionVerdict::Unconfirmed => {
                lines.push("- ⚠️ 规则已保存，但 nft 检测器尚未确认应用。".to_string());
            }
            forward_test::NftDetectionVerdict::NotApplied => {
                lines.push("- ⚠️ 规则已保存，但 nft 尚未确认应用。".to_string());
            }
        },
        NftConnectivityStatus::Unconfirmed { .. } => {
            lines.push("- ⚠️ 规则已保存，但 nft 检测器尚未确认应用。".to_string());
        }
        NftConnectivityStatus::SkippedGlobalDisabled => {
            lines.push("- ⚠️ 全局转发已关闭，该规则当前不会生效。".to_string());
        }
        NftConnectivityStatus::SkippedDisabled => {
            lines.push("- ⚠️ 规则未启用，不会生成 nft。".to_string());
        }
    }
    lines
}

fn target_tcp_ok_for_conclusion(
    rule: &forward_test::TestableRule,
    target_tcp: Option<bool>,
) -> bool {
    if rule.protocol == "udp" {
        return true;
    }
    target_tcp == Some(true)
}

/// 「测试转发规则连通性」结果页的简短外部访问提示。默认只显示必要信息，不再大段列出
/// HTTP/TCP/HTTPS/SNI 示例；用户输入 h 后再展示完整命令。
#[cfg(test)]
pub(crate) fn external_test_brief_lines(rule: &forward_test::TestableRule) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("外部访问测试：".to_string());
    lines.push("请在另一台机器访问：".to_string());
    lines.push(format!("  SERVER_IP:{}", rule.sport));
    lines.push(format!(
        "注意：本机 curl 127.0.0.1:{} 通常不能完整验证 DNAT PREROUTING。",
        rule.sport
    ));
    let proto_hint = match rule.protocol.as_str() {
        "tcp" => "本规则 protocol=tcp，可用 nc / curl 等 TCP 客户端验证。".to_string(),
        "udp" => "本规则 protocol=udp，建议用业务客户端验证；nc -vzu 仅作连通性参考。".to_string(),
        _ => "本规则 protocol=all，TCP / UDP 都会被转发。".to_string(),
    };
    lines.push(proto_hint);
    lines.push("输入 h 查看详细测试命令示例，按 Enter 返回。".to_string());
    lines
}

/// 「测试转发规则连通性」h 入口的完整外部测试命令。按协议、目标是否为域名分支：
/// - protocol=udp：仅列 UDP 示例，提示 nc -vzu 局限性
/// - protocol=tcp / all：列 TCP nc 示例
/// - target 是域名：HTTP / HTTPS+SNI 示例都带 Host / --connect-to
/// - target 是 IP：只列普通 TCP / HTTP 示例，不附 Host header
pub(crate) fn external_test_detailed_lines(rule: &forward_test::TestableRule) -> Vec<String> {
    let mut lines = Vec::new();
    let examples = forward_test::external_examples(rule);
    let target_is_domain = rule.target.parse::<std::net::IpAddr>().is_err();
    lines.push("详细外部测试命令：".to_string());
    match rule.protocol.as_str() {
        "udp" => {
            lines.push(format!("UDP 示例: nc -vzu SERVER_IP {}", rule.sport));
            lines.push("提示：nc -vzu 只能验证端口是否对 UDP 探测有回应；UDP 真实可达性请用业务客户端验证。".to_string());
        }
        _ => {
            lines.push(format!("TCP 示例: {}", examples.tcp));
            if target_is_domain {
                lines.push(format!("HTTP 示例: {}", examples.http));
                lines.push(format!("HTTPS/SNI 示例: {}", examples.https_sni));
                lines.push(
                    "提示：目标是域名时建议带 Host header / SNI，以匹配后端虚拟主机。".to_string(),
                );
                lines.push(
                    "提示：本项目不终止 TLS，不解密 HTTPS；证书 / SNI 取决于客户端访问域名和目标服务证书。".to_string(),
                );
            } else {
                lines.push(format!(
                    "HTTP 示例: curl -v http://SERVER_IP:{}/",
                    rule.sport
                ));
                lines.push("提示：目标是 IP，无需特别指定 Host header / SNI。".to_string());
            }
            if rule.protocol.as_str() == "all" {
                lines.push(format!(
                    "（protocol=all 还可使用 UDP 客户端测试 SERVER_IP:{} 的 UDP 路径）",
                    rule.sport
                ));
            }
        }
    }
    lines.push("如果测试后 counter 有变化，可回到 CLI 查看 Stats 流量统计。".to_string());
    lines.push(
        "注意：这些命令只用于外部连通性测试，与 GeoIP / last-good / egress_control 等准入功能是不同模块。".to_string(),
    );
    lines
}

/// 把 v0.4.2 的 nft 规则检测结果打印成结构化区块。
/// - 总是显示 self-nat / self-filter / protocol 子项，避免单一行误判。
/// - verdict 是综合结论（已应用 / 部分匹配 / 未确认 / 未应用）。
#[cfg(test)]
fn print_nft_detection_block(
    presence: &nat_common::forward_test::NftRulePresence,
    verdict: nat_common::forward_test::NftDetectionVerdict,
    rule: &nat_common::forward_test::TestableRule,
    nat_active: bool,
    last_apply_success: bool,
    last_apply_label: &str,
    refresh_interval_seconds: u64,
) {
    use nat_common::forward_test::NftDetectionVerdict;

    println!("nft 规则检测：");
    let need_v4 = matches!(rule.ip_version.as_str(), "ipv4" | "all");
    let need_v6 = matches!(rule.ip_version.as_str(), "ipv6" | "all");
    // v0.4.3：Redirect / localhost-Single 没有 FORWARD counter，避免在该路径下显示
    // "FORWARD out: 未找到 in: 未找到" 造成误解。
    let shape = nat_common::forward_test::detect_rule_shape(rule);
    let is_redirect = matches!(shape, nat_common::forward_test::NftRuleShape::Redirect);
    if need_v4 {
        println!(
            "  ip self-nat PREROUTING (nat-rule:id={}): {}",
            rule.id,
            yes_no(presence.nat_rule_v4_found)
        );
        if !is_redirect {
            println!(
                "  ip self-filter FORWARD out: {}  in: {}",
                yes_no(presence.forward_out_v4_found),
                yes_no(presence.forward_in_v4_found)
            );
        }
    }
    if need_v6 {
        println!(
            "  ip6 self-nat PREROUTING (nat-rule:id={}): {}",
            rule.id,
            yes_no(presence.nat_rule_v6_found)
        );
        if !is_redirect {
            println!(
                "  ip6 self-filter FORWARD out: {}  in: {}",
                yes_no(presence.forward_out_v6_found),
                yes_no(presence.forward_in_v6_found)
            );
        }
    }
    if is_redirect {
        println!(
            "  规则形态: redirect to :port (本机重定向，无 FORWARD counter；判定不要求 self-filter FORWARD)"
        );
    }
    println!(
        "  protocol 检测: tcp={}  udp={}  (规则期望 protocol={})",
        yes_no(presence.protocol_tcp_seen),
        yes_no(presence.protocol_udp_seen),
        rule.protocol
    );
    println!(
        "  nat.service: {}  最近一次 apply: {last_apply_label}",
        if nat_active {
            "active"
        } else {
            "inactive/unknown"
        }
    );
    println!("  检测结论: {}", verdict.label());

    match verdict {
        NftDetectionVerdict::Applied => {
            println!("  nft 规则已确认应用。");
        }
        NftDetectionVerdict::AppliedRedirect => {
            println!(
                "  nft 规则已确认应用（redirect 本机重定向，不经过 forward 链，无 FORWARD counter）。"
            );
        }
        NftDetectionVerdict::Partial => {
            println!(
                "  仅命中部分 IP family / protocol；如果规则 ip_version=all 或 protocol=all，可能某一侧 nft 表尚未应用，或 IPv6 未启用。"
            );
            println!("  请查看：");
            println!("    nft list table ip self-nat");
            println!("    nft list table ip self-filter");
            if need_v6 {
                println!("    nft list table ip6 self-nat");
                println!("    nft list table ip6 self-filter");
            }
        }
        NftDetectionVerdict::Unconfirmed => {
            // 服务 active + 最近 apply.success 但检测器没找到 → 不要直接说"未应用"
            println!(
                "  nft 规则：未能通过当前检测器确认，但 nat.service active 且最近一次 apply 成功 ({last_apply_label})。"
            );
            println!("  可能是检测条件未覆盖当前规则格式。请查看当前 nft 规则确认：");
            println!("    nft list table ip self-nat");
            println!("    nft list table ip self-filter");
            println!("    journalctl -u nat -n 120 --no-pager");
            println!(
                "  本工具不会因为检测器未确认就重启 nat.service 或绕过 safe apply 执行 nft -f。"
            );
        }
        NftDetectionVerdict::NotApplied => {
            if !nat_active {
                println!("  nat.service 未运行，转发规则不会应用。");
                println!("  请执行：");
                println!("    systemctl restart nat");
                println!("    systemctl status nat --no-pager -l");
                println!("    journalctl -u nat -n 120 --no-pager");
            } else if !last_apply_success {
                println!(
                    "  最近一次 apply 未成功 (最后事件: {last_apply_label})，规则可能尚未应用。"
                );
                println!("  请查看：");
                println!("    journalctl -u nat -n 120 --no-pager");
            } else {
                println!("  规则可能正在等待 nat.service 自动应用。");
                println!(
                    "  当前自动检测 / 刷新间隔：{refresh_interval_seconds} 秒（ddns.refresh_interval_seconds）。"
                );
                println!("  请稍后刷新，或手动执行：systemctl restart nat");
            }
        }
    }
}

#[cfg(test)]
fn yes_no(found: bool) -> &'static str {
    if found { "已找到" } else { "未找到" }
}

fn read_nft_json_ruleset() -> Result<String, io::Error> {
    let output = Command::new("/usr/sbin/nft")
        .arg("-j")
        .arg("list")
        .arg("ruleset")
        .output()?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).to_string(),
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
