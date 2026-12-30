//! 来源访问控制、SSH 来源检测、GeoIP 和出口限制。

use chrono::Local;
use nat_common::audit::{self, AuditResult};
use nat_common::dynamic_whitelist::{self, DynamicWhitelistState};
use nat_common::{
    AccessControlConfig, AccessControlMode, AuditConfig, SnatConfig, SnatMode, TomlConfig, geoip,
};
use serde_json::json;
use std::env;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use super::rules::parse_port;
use super::whitelist::{dynamic_whitelist_menu, effective_source_count};
use super::{
    MenuOutcome, audit_cli, audit_config_from, confirm, enabled_label, is_cancel,
    is_menu_refresh_command, load_toml_config, print_config_saved_hint, prompt, prompt_field,
    prompt_index, save_toml_config, wait_enter_to_return,
};

fn reload_with_access_draft(
    path: &str,
    draft: &TomlConfig,
    original: &AccessControlConfig,
) -> io::Result<TomlConfig> {
    let mut saved = load_toml_config(path)?;
    // 保留嵌套菜单的独立修改，但不能用旧草稿覆盖其他会话已保存的静态来源。
    if saved.access_control != *original {
        return Err(super::config_changed());
    }
    saved.access_control = draft.access_control.clone();
    Ok(saved)
}

pub(super) fn access_control_menu(path: &str) -> Result<(), io::Error> {
    let mut config = load_toml_config(path)?;
    let mut original = config.access_control.clone();
    loop {
        println!("====================================");
        println!("白名单 / 黑名单管理");
        println!("====================================");
        for line in format_access_control_brief_lines(&config) {
            println!("{line}");
        }
        println!(
            r#"1) 查看当前配置
2) 设置模式 off
3) 设置模式 whitelist
4) 设置模式 blacklist
5) 添加 IP/CIDR
6) 删除 IP/CIDR
7) 清空 entries
8) 动态 DDNS 来源白名单
9) 查询来源 IP 命中情况
10) 检测当前 SSH 来源 IP
11) 查看来源策略详情
12) 保存并应用
0) 返回主菜单
===================================="#
        );
        let choice = prompt("请选择操作: ")?;
        match choice.trim() {
            "1" => {
                print_access_entries(&config);
                wait_enter_to_return()?;
            }
            "2" => {
                config.access_control.mode = AccessControlMode::Off;
                println!("访问控制模式已设为 off。");
                wait_enter_to_return()?;
            }
            "3" => {
                println!(
                    "白名单只影响本项目转发端口，不影响 SSH；请确认需要访问转发端口的来源 IP 已加入白名单。"
                );
                let state = DynamicWhitelistState::load(&config.dynamic_whitelist.state_file);
                let file_sources =
                    match dynamic_whitelist::file_sources_for_config(&config.dynamic_whitelist) {
                        Ok(entries) => entries,
                        Err(e) => {
                            println!("文件白名单读取失败，已取消切换：{e}");
                            wait_enter_to_return()?;
                            continue;
                        }
                    };
                if whitelist_empty_lock_warning_needed(&config, &state, &file_sources) {
                    print_whitelist_empty_lock_warning(&config, &state);
                    let continue_on_empty = confirm("是否仍继续？[y/N]: ")?;
                    match apply_whitelist_mode_with_empty_guard(
                        path,
                        &mut config,
                        &state,
                        &file_sources,
                        continue_on_empty,
                    ) {
                        WhitelistModeApplyResult::Applied => {
                            println!("访问控制模式已设为 whitelist。");
                        }
                        WhitelistModeApplyResult::CancelledByEmptyWarning => {
                            continue;
                        }
                    }
                } else if confirm("确认切换到 whitelist? [y/N]: ")? {
                    config.access_control.mode = AccessControlMode::Whitelist;
                    println!("访问控制模式已设为 whitelist。");
                } else {
                    continue;
                }
                wait_enter_to_return()?;
            }
            "4" => {
                println!("黑名单只阻断本项目转发端口，不影响 SSH。");
                if !confirm("确认切换到 blacklist? [y/N]: ")? {
                    continue;
                }
                config.access_control.mode = AccessControlMode::Blacklist;
                println!("访问控制模式已设为 blacklist。");
                wait_enter_to_return()?;
            }
            "5" => {
                let Some(entry) = prompt_field("请输入 IP/CIDR: ", |value| {
                    validate_access_entry(value)?;
                    Ok(value.to_string())
                })?
                else {
                    continue;
                };
                add_access_entry(&mut config, entry);
                println!("entry 已加入待保存配置。");
                wait_enter_to_return()?;
            }
            "6" => {
                if delete_access_entry_interactive(&mut config)? == MenuOutcome::Done {
                    wait_enter_to_return()?;
                }
            }
            "7" => {
                if !confirm("确认清空 entries? [y/N]: ")? {
                    continue;
                }
                clear_access_entries(&mut config);
                println!("已清空静态条目，选择 12 保存。");
                wait_enter_to_return()?;
            }
            "8" => {
                dynamic_whitelist_menu(path)?;
                // 动态白名单单独保存，静态模式和条目仍是待保存的草稿。
                config = reload_with_access_draft(path, &config, &original)?;
            }
            "9" => {
                if query_source_ip_match_interactive(&config)? == MenuOutcome::Done {
                    wait_enter_to_return()?;
                }
            }
            "10" => {
                if detect_ssh_source_interactive(path, &mut config, &mut original)?
                    == MenuOutcome::Done
                {
                    wait_enter_to_return()?;
                }
            }
            "11" => {
                for line in format_source_policy_detail_lines(&config) {
                    println!("{line}");
                }
                wait_enter_to_return()?;
            }
            "12" => {
                config
                    .access_control
                    .validate()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                config = reload_with_access_draft(path, &config, &original)?;
                save_toml_config(path, &config, "access_control.update")?;
                original = config.access_control.clone();
                audit_cli(
                    path,
                    "access_control.update",
                    AuditResult::Ok,
                    json!({
                        "mode": config.access_control.mode.to_string(),
                        "entries": config.access_control.entries.len(),
                    }),
                );
                println!("访问控制配置已保存。");
                print_config_saved_hint(path, "access_control.update");
                wait_enter_to_return()?;
            }
            value if is_cancel(value) => break,
            value if is_menu_refresh_command(value) => break,
            "" => continue,
            _ => {
                println!("未知选项: {}", choice.trim());
                wait_enter_to_return()?;
            }
        }
    }
    Ok(())
}

/// 「白名单 / 黑名单管理」默认页摘要：只列来源访问控制相关字段，
/// 不展开 SNAT / MSS / egress_control / 评估顺序等长文本（这些走「查看来源策略详情」）。
pub(crate) fn format_access_control_brief_lines(config: &TomlConfig) -> Vec<String> {
    let state = DynamicWhitelistState::load(&config.dynamic_whitelist.state_file);
    format_access_control_brief_lines_with_state(config, &state)
}

pub(crate) fn format_access_control_brief_lines_with_state(
    config: &TomlConfig,
    state: &DynamicWhitelistState,
) -> Vec<String> {
    let dynamic_label = if config.dynamic_whitelist.enabled {
        "enabled"
    } else {
        "disabled"
    };
    let current_ips = dynamic_whitelist::current_ips_for_config(&config.dynamic_whitelist, state);
    let effective_sources =
        crate::dynamic_whitelist_effective_sources(&config.dynamic_whitelist, state);
    let stale_count = dynamic_whitelist::stale_count_for_config(&config.dynamic_whitelist, state);
    let geoip_label = if config.geoip.enabled && config.geoip.forward.enabled {
        "enabled"
    } else {
        "disabled"
    };
    let ssh_geoip_label = if config.geoip.enabled && config.geoip.ssh.enabled {
        "enabled"
    } else {
        "disabled"
    };
    let global_label = enabled_label(config.global.enabled);
    let mut lines = vec![
        "来源访问控制：".to_string(),
        format!("  mode: {}", config.access_control.mode),
        format!("  静态 entries: {}", config.access_control.entries.len()),
        format!(
            "  dynamic_whitelist: {dynamic_label}, domains={}, current_ips={}, stale={stale_count}",
            config.dynamic_whitelist.domains.len(),
            current_ips.len()
        ),
        format!(
            "  file_sources: {}, effective sources: {}",
            config.dynamic_whitelist.file_sources.len(),
            effective_source_count(&effective_sources)
        ),
        format!(
            "  cidr_expand_ipv4: {}",
            if config.dynamic_whitelist.cidr_expand_ipv4 == 24 {
                "true"
            } else {
                "false"
            }
        ),
        format!("  GeoIP forward: {geoip_label}"),
        format!("  SSH GeoIP: {ssh_geoip_label}"),
        format!("  global forwarding: {global_label}"),
        String::new(),
        "最终来源判断：".to_string(),
        "  黑名单优先拒绝".to_string(),
        "  whitelist 模式：静态 entries OR dynamic_whitelist".to_string(),
        "  GeoIP 同时启用时继续 AND 叠加".to_string(),
        String::new(),
        "提示：".to_string(),
        "  dynamic_whitelist 只有在 access_control.mode = whitelist 时才参与放行。".to_string(),
        "  egress_control 是目标 IP 限制，不在此处管理。".to_string(),
        "  global.enabled=false 时，所有转发规则都会临时停用。".to_string(),
    ];
    if !config.global.enabled {
        lines.push("  警告：global forwarding 当前为 disabled，所有转发规则临时停用。".to_string());
    }
    if config.access_control.mode == AccessControlMode::Whitelist
        && config.access_control.entries.is_empty()
        && effective_sources.is_ok_and(|entries| entries.is_empty())
    {
        lines.push(
            "  warning: whitelist 模式下静态 entries=0 且动态来源（含文件）为空，可能拒绝所有来源。"
                .to_string(),
        );
    }
    if config.dynamic_whitelist.enabled
        && config.access_control.mode != AccessControlMode::Whitelist
    {
        lines.push("  提示：动态白名单只解析和显示状态，不参与放行。".to_string());
    }
    lines
}

fn query_source_ip_match_interactive(config: &TomlConfig) -> io::Result<MenuOutcome> {
    let Some(input) = prompt_field("请输入来源 IP: ", |value| {
        value
            .parse::<IpAddr>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "请输入合法 IPv4 / IPv6 地址"))
    })?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    let state = DynamicWhitelistState::load(&config.dynamic_whitelist.state_file);
    match format_source_ip_match_lines(config, &state, &input.to_string()) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
        }
        Err(e) => {
            println!("查询失败: {e}");
        }
    }
    Ok(MenuOutcome::Done)
}

pub(crate) fn format_source_ip_match_lines(
    config: &TomlConfig,
    state: &DynamicWhitelistState,
    input: &str,
) -> Result<Vec<String>, String> {
    let ip: IpAddr = input
        .trim()
        .parse()
        .map_err(|_| "请输入合法 IPv4 / IPv6 地址".to_string())?;
    let static_hit = find_matching_source_entry(ip, &config.access_control.entries);
    let blacklist_hit = if config.access_control.mode == AccessControlMode::Blacklist {
        static_hit.clone()
    } else {
        None
    };
    let dynamic_hits = dynamic_source_matches(config, state, ip)
        .map_err(|e| format!("文件白名单读取失败，无法判断：{e}"))?;
    let geoip_result = evaluate_geoip_source_match(config, ip);
    let final_assessment = assess_final_source_decision(
        config,
        static_hit.as_ref(),
        blacklist_hit.as_ref(),
        &dynamic_hits,
        geoip_result,
    );
    let dynamic_match_label = dynamic_match_label(config, ip, &dynamic_hits);

    let mut lines = vec![
        "================================".to_string(),
        "来源 IP 命中查询".to_string(),
        "================================".to_string(),
        String::new(),
        format!("输入 IP：{ip}"),
        String::new(),
        "1. access_control".to_string(),
        format!("- mode: {}", config.access_control.mode),
        format!(
            "- 静态 entries: {}",
            match &static_hit {
                Some(entry) => format!("命中 {entry}"),
                None => "未命中".to_string(),
            }
        ),
        format!(
            "- blacklist: {}",
            match (&config.access_control.mode, &blacklist_hit) {
                (AccessControlMode::Blacklist, Some(entry)) => format!("命中 {entry}"),
                (AccessControlMode::Blacklist, None) => "未命中".to_string(),
                _ => "未启用".to_string(),
            }
        ),
        String::new(),
        "2. dynamic_whitelist".to_string(),
        format!("- enabled: {}", config.dynamic_whitelist.enabled),
        "- 生效条件: access_control.mode = whitelist".to_string(),
        format!("- 当前动态 IP: {dynamic_match_label}"),
        format!(
            "- 命中来源: {}",
            if dynamic_hits.is_empty() {
                "无".to_string()
            } else {
                dynamic_hits
                    .iter()
                    .map(|hit| {
                        hit.domain
                            .clone()
                            .unwrap_or_else(|| format!("文件白名单 {}", hit.entry))
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
        format!(
            "- cidr_expand_ipv4: {}",
            if config.dynamic_whitelist.cidr_expand_ipv4 == 24 {
                "true"
            } else {
                "false"
            }
        ),
    ];
    let expanded_hits = dynamic_hits
        .iter()
        .filter(|hit| hit.domain.is_some() && hit.entry.contains('/'))
        .map(|hit| hit.entry.clone())
        .collect::<std::collections::BTreeSet<_>>();
    if !expanded_hits.is_empty() {
        lines.push(format!(
            "- 扩展网段: {}",
            expanded_hits.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    lines.extend([
        String::new(),
        "3. GeoIP 来源限制".to_string(),
        format!(
            "- forward: {}",
            if config.geoip.enabled && config.geoip.forward.enabled {
                "enabled"
            } else {
                "disabled"
            }
        ),
        format!("- 结果: {}", geoip_source_result_label(geoip_result)),
        "- 说明：GeoIP 与 access_control 是 AND 叠加".to_string(),
        String::new(),
        "4. 最终判断".to_string(),
        format!("- 允许：{}", final_assessment.allow_label),
        "- 原因：".to_string(),
    ]);
    for reason in final_assessment.reasons {
        lines.push(format!("  - {reason}"));
    }
    Ok(lines)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DynamicSourceMatch {
    domain: Option<String>,
    entry: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GeoipSourceResult {
    Disabled,
    Unchecked,
    Hit,
    Miss,
    DataUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceFinalAssessment {
    allow_label: &'static str,
    reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WhitelistModeApplyResult {
    Applied,
    CancelledByEmptyWarning,
}

fn find_matching_source_entry(ip: IpAddr, entries: &[String]) -> Option<String> {
    entries
        .iter()
        .find(|entry| source_entry_matches_ip(ip, entry))
        .cloned()
}

fn source_entry_matches_ip(ip: IpAddr, entry: &str) -> bool {
    if let Ok(addr) = entry.parse::<IpAddr>() {
        return addr == ip;
    }
    entry
        .parse::<ipnetwork::IpNetwork>()
        .map(|network| network.contains(ip))
        .unwrap_or(false)
}

fn dynamic_source_matches(
    config: &TomlConfig,
    state: &DynamicWhitelistState,
    ip: IpAddr,
) -> io::Result<Vec<DynamicSourceMatch>> {
    if !config.dynamic_whitelist.enabled {
        return Ok(Vec::new());
    }
    let mut hits = Vec::new();
    for domain_config in config
        .dynamic_whitelist
        .domains
        .iter()
        .filter(|domain| domain.enabled)
    {
        let Some(domain_state) =
            state.find_domain_state(&domain_config.name, &domain_config.domain)
        else {
            continue;
        };
        let ips =
            dynamic_whitelist::current_ips_for_domain(&config.dynamic_whitelist, domain_state);
        for entry in dynamic_whitelist::expand_effective_sources(
            &ips,
            config.dynamic_whitelist.cidr_expand_ipv4,
        ) {
            if source_entry_matches_ip(ip, &entry) {
                hits.push(DynamicSourceMatch {
                    domain: Some(domain_config.domain.clone()),
                    entry,
                });
                break;
            }
        }
    }
    let files = dynamic_whitelist::file_sources_for_config(&config.dynamic_whitelist)?;
    if let Some(entry) = find_matching_source_entry(ip, &files) {
        hits.push(DynamicSourceMatch {
            domain: None,
            entry,
        });
    }
    Ok(hits)
}

fn dynamic_match_label(
    config: &TomlConfig,
    ip: IpAddr,
    dynamic_hits: &[DynamicSourceMatch],
) -> &'static str {
    if !config.dynamic_whitelist.enabled {
        return "未启用";
    }
    if matches!(ip, IpAddr::V6(_))
        && !config.dynamic_whitelist.resolve_ipv6
        && config.dynamic_whitelist.file_sources.is_empty()
    {
        return "不适用 / 未启用 IPv6 dynamic whitelist";
    }
    if dynamic_hits.is_empty() {
        "未命中"
    } else {
        "命中"
    }
}

fn evaluate_geoip_source_match(config: &TomlConfig, ip: IpAddr) -> GeoipSourceResult {
    if !(config.geoip.enabled && config.geoip.forward.enabled) {
        return GeoipSourceResult::Disabled;
    }
    if !matches!(ip, IpAddr::V4(_)) {
        return GeoipSourceResult::Unchecked;
    }
    if config.geoip.allow_lan
        && find_matching_source_entry(ip, &config.geoip.lan_ipv4_cidrs()).is_some()
    {
        return GeoipSourceResult::Hit;
    }
    let Ok(content) = fs::read_to_string(&config.geoip.cn4_file) else {
        return GeoipSourceResult::DataUnavailable;
    };
    if geoip::validate_cn4_content(&content).is_err() {
        return GeoipSourceResult::DataUnavailable;
    }
    let cidrs = geoip::extract_ipv4_cidrs(&content);
    if cidrs.is_empty() {
        return GeoipSourceResult::DataUnavailable;
    }
    if find_matching_source_entry(ip, &cidrs).is_some() {
        GeoipSourceResult::Hit
    } else {
        GeoipSourceResult::Miss
    }
}

fn geoip_source_result_label(result: GeoipSourceResult) -> &'static str {
    match result {
        GeoipSourceResult::Disabled | GeoipSourceResult::Unchecked => "未检查",
        GeoipSourceResult::Hit => "命中",
        GeoipSourceResult::Miss => "不命中",
        GeoipSourceResult::DataUnavailable => "数据不可用",
    }
}

fn assess_final_source_decision(
    config: &TomlConfig,
    static_hit: Option<&String>,
    blacklist_hit: Option<&String>,
    dynamic_hits: &[DynamicSourceMatch],
    geoip_result: GeoipSourceResult,
) -> SourceFinalAssessment {
    let mut reasons = Vec::new();
    let access_allowed = match config.access_control.mode {
        AccessControlMode::Off => {
            reasons.push("access_control=off，来源未受白名单限制".to_string());
            true
        }
        AccessControlMode::Blacklist => {
            if blacklist_hit.is_some() {
                reasons.push("blacklist 命中，优先拒绝".to_string());
                false
            } else {
                reasons.push("blacklist 未命中".to_string());
                true
            }
        }
        AccessControlMode::Whitelist => {
            let static_allowed = static_hit.is_some();
            let dynamic_allowed = !dynamic_hits.is_empty();
            if static_allowed {
                reasons.push("whitelist 模式下命中静态白名单".to_string());
            }
            if dynamic_allowed {
                reasons.push("whitelist 模式下命中 dynamic_whitelist".to_string());
            }
            if static_allowed || dynamic_allowed {
                true
            } else {
                reasons.push("whitelist 模式下未命中静态白名单或 dynamic_whitelist".to_string());
                false
            }
        }
    };

    if !access_allowed {
        return SourceFinalAssessment {
            allow_label: "否",
            reasons,
        };
    }

    match geoip_result {
        GeoipSourceResult::Hit => {
            reasons.push("GeoIP 命中".to_string());
            SourceFinalAssessment {
                allow_label: "是",
                reasons,
            }
        }
        GeoipSourceResult::Miss => {
            reasons.push("GeoIP 未命中，最终拒绝".to_string());
            SourceFinalAssessment {
                allow_label: "否",
                reasons,
            }
        }
        GeoipSourceResult::DataUnavailable => {
            reasons.push("GeoIP 数据不可用，无法完全判断".to_string());
            SourceFinalAssessment {
                allow_label: "无法完全判断",
                reasons,
            }
        }
        GeoipSourceResult::Disabled | GeoipSourceResult::Unchecked => SourceFinalAssessment {
            allow_label: "是",
            reasons,
        },
    }
}

fn whitelist_empty_lock_warning_needed(
    config: &TomlConfig,
    state: &DynamicWhitelistState,
    file_sources: &[String],
) -> bool {
    config.access_control.entries.is_empty()
        && file_sources.is_empty()
        && dynamic_whitelist::effective_sources_for_config(&config.dynamic_whitelist, state)
            .is_empty()
}

fn print_whitelist_empty_lock_warning(config: &TomlConfig, state: &DynamicWhitelistState) {
    let enabled_domains = config
        .dynamic_whitelist
        .domains
        .iter()
        .filter(|domain| domain.enabled)
        .count();
    let usable_sources =
        dynamic_whitelist::effective_sources_for_config(&config.dynamic_whitelist, state);
    println!();
    println!("警告：你正在启用 whitelist 模式，但当前没有可用来源白名单。");
    println!("这可能导致所有来源都无法访问转发入口。");
    println!("建议先添加静态 IP/CIDR，或确认 dynamic_whitelist 的域名解析或文件来源有效。");
    println!(
        "当前检查：静态 entries={}，dynamic_whitelist.enabled={}，enabled domains={}，可用动态来源={}",
        config.access_control.entries.len(),
        config.dynamic_whitelist.enabled,
        enabled_domains,
        usable_sources.len()
    );
    println!("不会自动添加当前 SSH IP，也不会自动放开来源。");
    println!();
}

fn apply_whitelist_mode_with_empty_guard(
    path: &str,
    config: &mut TomlConfig,
    state: &DynamicWhitelistState,
    file_sources: &[String],
    continue_on_empty_warning: bool,
) -> WhitelistModeApplyResult {
    let empty_warning = whitelist_empty_lock_warning_needed(config, state, file_sources);
    if empty_warning && !continue_on_empty_warning {
        return WhitelistModeApplyResult::CancelledByEmptyWarning;
    }
    config.access_control.mode = AccessControlMode::Whitelist;
    if empty_warning {
        audit_whitelist_empty_override(path, config, state);
    }
    WhitelistModeApplyResult::Applied
}

fn audit_whitelist_empty_override(path: &str, config: &TomlConfig, state: &DynamicWhitelistState) {
    let enabled_domains = config
        .dynamic_whitelist
        .domains
        .iter()
        .filter(|domain| domain.enabled)
        .count();
    audit_cli(
        path,
        "access_control.whitelist.empty_override",
        AuditResult::Warn,
        json!({
            "mode": config.access_control.mode.to_string(),
            "entries": config.access_control.entries.len(),
            "dynamic_whitelist_enabled": config.dynamic_whitelist.enabled,
            "dynamic_whitelist_enabled_domains": enabled_domains,
            "dynamic_whitelist_usable_sources": dynamic_whitelist::effective_sources_for_config(&config.dynamic_whitelist, state).len(),
        }),
    );
}

/// 「查看来源策略详情」聚合页：复用 format_combined_policy_status 的完整组合策略文本，
/// 让默认白名单 / 黑名单管理页面保持简洁，详情按需展开。
pub(crate) fn format_source_policy_detail_lines(config: &TomlConfig) -> Vec<String> {
    format_combined_policy_status(config)
}

fn print_access_entries(config: &TomlConfig) {
    if config.access_control.entries.is_empty() {
        println!("  (empty)");
        return;
    }
    for (index, entry) in config.access_control.entries.iter().enumerate() {
        println!("{}) {entry}", index + 1);
    }
}

fn delete_access_entry_interactive(config: &mut TomlConfig) -> io::Result<MenuOutcome> {
    print_access_entries(config);
    let entries = &config.access_control.entries;
    if entries.is_empty() {
        return Ok(MenuOutcome::Done);
    }
    let Some(index) = prompt_index("请输入要删除的静态条目编号: ", entries.len())?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    if !confirm(&format!("确认删除静态条目 {}？[y/N]: ", entries[index]))? {
        return Ok(MenuOutcome::Cancelled);
    }
    delete_access_entry(config, index)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    println!("已移除静态条目，选择 12 保存。");
    Ok(MenuOutcome::Done)
}

pub(crate) fn validate_access_entry(entry: &str) -> Result<(), io::Error> {
    if entry.parse::<std::net::IpAddr>().is_ok() || entry.parse::<ipnetwork::IpNetwork>().is_ok() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "entries 只支持 IP/CIDR，不支持域名",
        ))
    }
}

pub(crate) fn add_access_entry(config: &mut TomlConfig, entry: String) {
    if !config.access_control.entries.contains(&entry) {
        config.access_control.entries.push(entry);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshSourceDetection {
    pub ip: IpAddr,
    pub detected_from: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SshSourceAddOutcome {
    Added { cidr: String },
    AlreadyExists { cidr: String },
    RefusedBlacklist,
}

fn detect_ssh_source_interactive(
    config_path: &str,
    draft: &mut TomlConfig,
    original: &mut AccessControlConfig,
) -> io::Result<MenuOutcome> {
    let Some(detection) = detect_current_ssh_source() else {
        println!("未检测到 SSH 来源 IP。");
        println!("可能是本地控制台、非 SSH 会话、sudo 未保留环境变量，或通过跳板进入。");
        println!("你仍可以手动添加 IP/CIDR。");
        return Ok(MenuOutcome::Done);
    };
    println!("当前 SSH 来源 IP：{}", detection.ip);
    if draft.access_control.mode == AccessControlMode::Blacklist {
        println!("当前草稿为 blacklist，不添加 SSH 来源 IP，避免误封自己。");
        return Ok(MenuOutcome::Done);
    }
    let mut config = load_toml_config(config_path)?;
    if config.access_control != *original {
        return Err(super::config_changed());
    }
    match config.access_control.mode {
        AccessControlMode::Blacklist => {
            println!(
                "当前 access_control.mode=blacklist，此入口不会添加 SSH 来源 IP，避免误封自己。"
            );
            println!("如需切换为 whitelist，请先调整模式。");
            return Ok(MenuOutcome::Done);
        }
        AccessControlMode::Off => {
            println!(
                "当前 access_control.mode=off，添加后暂不生效；切换到 whitelist 后才会作为来源白名单使用。"
            );
        }
        AccessControlMode::Whitelist => {
            println!("当前 access_control.mode=whitelist，添加后会作为静态白名单生效。");
        }
    }

    let Some(cidr) = choose_ssh_source_cidr_interactive(detection.ip)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    if !confirm(&format!("确认将 {cidr} 加入静态白名单 entries？[y/N]: "))? {
        return Ok(MenuOutcome::Cancelled);
    }
    match add_ssh_source_entry_to_config(&mut config, &cidr)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
    {
        SshSourceAddOutcome::Added { cidr } => {
            save_toml_config(config_path, &config, "access_control.ssh_source.add")?;
            *original = config.access_control;
            add_access_entry(draft, cidr.clone());
            audit_ssh_source_add(&audit_config_from(config_path), &detection, &cidr);
            println!("已加入静态 entries：{cidr}");
            println!("不会自动启用 whitelist，请按需手动切换 access_control.mode。");
            print_config_saved_hint(config_path, "access_control.ssh_source.add");
        }
        SshSourceAddOutcome::AlreadyExists { cidr } => {
            add_access_entry(draft, cidr.clone());
            println!("该 IP/CIDR 已存在，不重复添加：{cidr}");
        }
        SshSourceAddOutcome::RefusedBlacklist => {
            println!("当前 access_control.mode=blacklist，此入口不会添加 SSH 来源 IP。");
        }
    }
    Ok(MenuOutcome::Done)
}

fn choose_ssh_source_cidr_interactive(ip: IpAddr) -> Result<Option<String>, io::Error> {
    match ip {
        IpAddr::V4(ipv4) => {
            let exact = ssh_source_exact_cidr(ip);
            let broad = ssh_source_ipv4_24_cidr(ipv4);
            println!("建议添加范围：");
            println!("  1) /32 精确 IP ({exact})");
            println!("  2) /24 网段 ({broad})");
            println!("  0) 取消");
            prompt_field("请选择 [1/2/0，默认 1]: ", |choice| match choice {
                "" | "1" => Ok(exact.clone()),
                "2" => {
                    println!("/24 会扩大来源范围，仅在移动网络或运营商出口频繁变化时使用。");
                    Ok(broad.clone())
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "请选择列表中的编号",
                )),
            })
        }
        IpAddr::V6(_) => {
            let exact = ssh_source_exact_cidr(ip);
            println!("建议添加范围：");
            println!("  1) /128 精确地址 ({exact})");
            println!("  0) 取消");
            println!("IPv6 不提供 /64 自动扩展；如需更大范围请手动添加并自行评估风险。");
            prompt_field("请选择 [1/0，默认 1]: ", |choice| match choice {
                "" | "1" => Ok(exact.clone()),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "请选择列表中的编号",
                )),
            })
        }
    }
}

pub(crate) fn detect_current_ssh_source() -> Option<SshSourceDetection> {
    detect_ssh_source_from_env_vars(|name| env::var(name).ok())
}

pub(crate) fn detect_ssh_source_from_env_vars<F>(mut get_env: F) -> Option<SshSourceDetection>
where
    F: FnMut(&str) -> Option<String>,
{
    for name in ["SSH_CONNECTION", "SSH_CLIENT"] {
        if let Some(value) = get_env(name)
            && let Some(ip) = parse_ssh_source_ip(&value)
        {
            return Some(SshSourceDetection {
                ip,
                detected_from: name,
            });
        }
    }
    None
}

fn parse_ssh_source_ip(value: &str) -> Option<IpAddr> {
    value.split_whitespace().next()?.parse().ok()
}

fn ssh_source_ipv4_24_cidr(ip: std::net::Ipv4Addr) -> String {
    let octets = ip.octets();
    format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])
}

fn ssh_source_exact_cidr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ipv4) => format!("{ipv4}/32"),
        IpAddr::V6(ipv6) => format!("{ipv6}/128"),
    }
}

pub(crate) fn add_ssh_source_entry_to_config(
    config: &mut TomlConfig,
    cidr: &str,
) -> Result<SshSourceAddOutcome, String> {
    if config.access_control.mode == AccessControlMode::Blacklist {
        return Ok(SshSourceAddOutcome::RefusedBlacklist);
    }
    validate_access_entry(cidr).map_err(|e| e.to_string())?;
    if config
        .access_control
        .entries
        .iter()
        .any(|entry| entry == cidr)
    {
        return Ok(SshSourceAddOutcome::AlreadyExists {
            cidr: cidr.to_string(),
        });
    }
    config.access_control.entries.push(cidr.to_string());
    Ok(SshSourceAddOutcome::Added {
        cidr: cidr.to_string(),
    })
}

fn audit_ssh_source_add(audit_cfg: &AuditConfig, detection: &SshSourceDetection, cidr: &str) {
    audit::log_event(
        audit_cfg,
        "access_control.ssh_source.add",
        AuditResult::Ok,
        json!({
            "ip": detection.ip.to_string(),
            "cidr": cidr,
            "detected_from": detection.detected_from,
        }),
    );
}

pub(crate) fn delete_access_entry(config: &mut TomlConfig, index: usize) -> Result<String, String> {
    if index >= config.access_control.entries.len() {
        return Err("entry index 超出范围".to_string());
    }
    Ok(config.access_control.entries.remove(index))
}

pub(crate) fn clear_access_entries(config: &mut TomlConfig) {
    config.access_control.entries.clear();
}

pub(super) fn show_recent_source_design() {
    println!("====================================");
    println!("最近来源 IP 观察（手动排查）");
    println!("====================================");
    println!("当前版本**不**自动采集最近来源 IP；这是一个手动排查辅助入口，");
    println!("不依赖白名单 / 黑名单，也不会自动放行或封禁来源 IP。");
    println!();
    println!("可以在 shell 中手动执行以下命令观察最近访问者：");
    println!(
        "  conntrack -L                              # 查看活跃连接表的来源 IP（需要 conntrack 工具）"
    );
    println!("  nft list table ip self-nat                # 看 PREROUTING 计数器递增情况");
    println!(
        "  nft list table ip self-filter             # 看 FORWARD nat-traffic counter 是否有 in 流量"
    );
    println!("  journalctl -u nat -n 120 --no-pager       # 看 nat.service 最近行为");
    println!();
    println!("如果你希望把某个来源 IP 加入白名单 / 黑名单，请使用主菜单 11)。");
    println!("如果你希望按地区限制（只允许中国大陆来源），请使用 12) GeoIP / CN IP 限制。");
    println!("本项目不会自动安装 conntrack；也不会持续后台采集来源 IP，避免增加常驻成本。");
}

pub(super) fn geoip_menu(config_path: &str) -> Result<(), io::Error> {
    loop {
        show_geoip_status(config_path);
        println!(
            r#"====================================
GeoIP / CN IP 限制
====================================
1) 查看 GeoIP 状态
2) 下载 / 更新 CN IP set
3) 启用 / 禁用转发端口 CN 限制
4) 启用 / 禁用 SSH CN 限制
5) 设置 SSH 端口
6) 设置 CN IP set 更新间隔
0) 返回主菜单
===================================="#
        );
        let choice = prompt("请选择操作: ")?;
        let outcome = match choice.trim() {
            "1" => {
                show_geoip_status(config_path);
                MenuOutcome::Done
            }
            "2" => match update_cn4_set_interactive(config_path) {
                Ok(outcome) => outcome,
                Err(e) => {
                    println!("更新 CN IP set 失败: {e}");
                    MenuOutcome::Done
                }
            },
            "3" => toggle_geoip_forward(config_path)?,
            "4" => toggle_geoip_ssh(config_path)?,
            "5" => set_geoip_ssh_port(config_path)?,
            "6" => set_geoip_update_interval(config_path)?,
            "quit" | "exit" => break,
            value if is_cancel(value) => break,
            value if is_menu_refresh_command(value) => break,
            "" => continue,
            _ => {
                println!("未知选项: {}", choice.trim());
                continue;
            }
        };
        if outcome == MenuOutcome::Done {
            wait_enter_to_return()?;
        }
    }
    Ok(())
}

fn show_geoip_status(config_path: &str) {
    let config = match load_toml_config(config_path) {
        Ok(c) => c,
        Err(e) => {
            println!("读取配置失败: {e}");
            return;
        }
    };
    let geoip = &config.geoip;
    println!("====================================");
    println!("GeoIP 状态");
    println!("====================================");
    println!(
        "GeoIP 总开关：{}",
        if geoip.enabled { "enabled" } else { "disabled" }
    );
    println!("provider：{}", geoip.provider);
    println!("cn4_url：{}", geoip.cn4_url);
    println!("cn4_file：{}", geoip.cn4_file);
    match fs::metadata(&geoip.cn4_file) {
        Ok(meta) => {
            println!("CN IP set 文件：存在");
            println!("CN IP set 大小：{} bytes", meta.len());
            if let Ok(modified) = meta.modified() {
                println!("CN IP set 更新时间：{}", format_system_time(modified));
            }
        }
        Err(_) => {
            println!("CN IP set 文件：不存在");
            println!("提示：请先执行 '下载 / 更新 CN IP set'");
        }
    }
    println!(
        "转发端口 CN 限制：{}",
        if geoip.forward.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!(
        "SSH CN 限制：{}",
        if geoip.ssh.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!("SSH 端口：{}", geoip.ssh.port);
    println!("允许 LAN：{}", geoip.allow_lan);
    println!("LAN CIDR：{}", geoip.lan_cidrs.join(", "));
    println!("更新间隔（小时）：{}", geoip.update_interval_hours);
    println!();
    for line in format_combined_policy_status(&config) {
        println!("{line}");
    }
}

pub(crate) fn format_combined_policy_status(config: &TomlConfig) -> Vec<String> {
    let mut lines = Vec::new();
    let ac_mode = &config.access_control.mode;
    let ac_count = config.access_control.entries.len();
    let dynamic_enabled = config.dynamic_whitelist.enabled;
    let dynamic_domains = config.dynamic_whitelist.domains.len();
    let geoip_forward = config.geoip.enabled && config.geoip.forward.enabled;
    let geoip_ssh = config.geoip.enabled && config.geoip.ssh.enabled;
    let egress_enabled = config.egress_control.enabled;
    let egress_count = config.egress_control.allowed_target_cidrs.len();

    lines.push("------------------------------------".to_string());
    lines.push("组合策略 (access_control + GeoIP + egress + SNAT + MSS)".to_string());
    lines.push("------------------------------------".to_string());
    lines.push(format!(
        "global forwarding（全局转发开关）：{}",
        enabled_label(config.global.enabled)
    ));
    if !config.global.enabled {
        lines.push("当前不会生成转发规则。规则配置仍保留。".to_string());
    }
    lines.push(format!(
        "access_control（自定义来源 IP 限制）：模式={ac_mode} entries={ac_count}"
    ));
    lines.push(format!(
        "dynamic_whitelist（动态 DDNS 来源白名单）：{} domains={} file_sources={}",
        enabled_label(dynamic_enabled),
        dynamic_domains,
        config.dynamic_whitelist.file_sources.len()
    ));
    lines.push(format!(
        "GeoIP 来源限制（国家/地区 IP）：转发端口={} SSH={}",
        enabled_label(geoip_forward),
        enabled_label(geoip_ssh)
    ));
    lines.push(format!(
        "egress_control（目标 IP / IP 段限制）：{} allowed_target_cidrs={}",
        enabled_label(egress_enabled),
        egress_count
    ));
    lines.push(format!(
        "SNAT（源地址改写）：{}",
        describe_snat_mode(&config.snat)
    ));
    lines.push(format!(
        "MSS clamp（TCP MSS 调整）：{} size={}",
        enabled_label(config.mss_clamp.enabled),
        config.mss_clamp.size
    ));
    lines.push(
        "评估顺序：黑名单 > 白名单（静态 + dynamic_whitelist）> GeoIP（同时启用 = AND）"
            .to_string(),
    );
    lines.push(combined_allow_summary(ac_mode, geoip_forward));
    lines.push(combined_target_summary(egress_enabled, egress_count));
    if config.snat.mode == SnatMode::Off {
        lines.push(
            "警告：未生成 SNAT，需自行保证回程路由。SNAT=off 不会生成 masquerade / snat 规则，转发可能不通；普通 VPS 推荐 masquerade。".to_string(),
        );
    }
    if config.snat.mode == SnatMode::Fixed {
        lines.push(
            "提示：fixed SNAT 第一版仅支持 IPv4；IPv6 / NAT66 规则会回退到 masquerade。"
                .to_string(),
        );
    }
    if config.mss_clamp.enabled {
        lines.push(
            "提示：MSS clamp 仅作用于本项目转发相关 TCP 流量（按 DNAT 后目标端口匹配），不影响 UDP 或非本项目端口。".to_string(),
        );
    }
    lines.push(
        "说明：access_control / dynamic_whitelist / GeoIP 是来源 IP 限制；egress_control 是目标 IP 限制；SNAT 是源地址改写；MSS clamp 是 TCP MSS 调整。这些功能叠加生效，不是互相覆盖。".to_string(),
    );
    lines.push("注意：黑名单/白名单不影响 SSH；GeoIP SSH 限制由 geoip.ssh 单独控制。".to_string());
    lines
}

fn describe_snat_mode(snat: &SnatConfig) -> String {
    match snat.mode {
        SnatMode::Masquerade => "masquerade".to_string(),
        SnatMode::Off => "off（不生成 SNAT 规则）".to_string(),
        SnatMode::Fixed => {
            if snat.fixed_source_ip.trim().is_empty() {
                "fixed（fixed_source_ip 未设置，将回退到 masquerade）".to_string()
            } else {
                format!("fixed snat to {}", snat.fixed_source_ip)
            }
        }
    }
}

fn combined_target_summary(egress_enabled: bool, egress_count: usize) -> String {
    if !egress_enabled {
        "最终目标策略：未启用 egress_control，允许转发到任意目标 IP".to_string()
    } else if egress_count == 0 {
        "最终目标策略：egress_control 已启用但 allowed_target_cidrs 为空，所有转发规则都会被跳过"
            .to_string()
    } else {
        format!(
            "最终目标策略：仅允许转发到 allowed_target_cidrs 内的目标 IP（共 {egress_count} 条）"
        )
    }
}

fn combined_allow_summary(mode: &AccessControlMode, geoip_forward: bool) -> String {
    match (mode, geoip_forward) {
        (AccessControlMode::Off, false) => "允许 = 所有来源（未启用任何来源限制）".to_string(),
        (AccessControlMode::Off, true) => "允许 = 属于 CN/LAN".to_string(),
        (AccessControlMode::Blacklist, false) => "允许 = 不在黑名单".to_string(),
        (AccessControlMode::Blacklist, true) => "允许 = 不在黑名单 AND 属于 CN/LAN".to_string(),
        (AccessControlMode::Whitelist, false) => {
            "允许 = 在白名单（静态 + dynamic_whitelist）".to_string()
        }
        (AccessControlMode::Whitelist, true) => {
            "允许 = 在白名单（静态 + dynamic_whitelist）AND 属于 CN/LAN".to_string()
        }
    }
}

fn format_system_time(time: std::time::SystemTime) -> String {
    let dt: chrono::DateTime<Local> = time.into();
    dt.format("%Y-%m-%d %H:%M:%S").to_string()
}

pub(crate) fn update_cn4_set_interactive(config_path: &str) -> io::Result<MenuOutcome> {
    let config = load_toml_config(config_path)?;
    let geoip_config = &config.geoip;
    println!(
        "准备下载 {} 到 {}",
        geoip_config.cn4_url, geoip_config.cn4_file
    );
    if !confirm("继续下载? [y/N]: ")? {
        return Ok(MenuOutcome::Cancelled);
    }
    let url = geoip_config.cn4_url.clone();
    let path = geoip_config.cn4_file.clone();
    let report = geoip::download_and_update_with(&url, &path, download_via_curl)?;
    println!("CN IP set 已更新");
    println!("文件路径：{}", report.path.display());
    println!("文件大小：{} bytes", report.size_bytes);
    println!("更新时间：{}", Local::now().format("%Y-%m-%d %H:%M:%S"));
    // 下载 CN IP set 文件本身就属于 GeoIP 规则的数据源；nat.service 会读取新文件并重新生成 set
    print_config_saved_hint(config_path, "geoip.update_interval.update");
    Ok(MenuOutcome::Done)
}

fn download_via_curl(url: &str) -> Result<String, io::Error> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cn4_url 必须是 http(s):// 开头: {url}"),
        ));
    }
    let output = Command::new("curl")
        .arg("-fsSL")
        .arg("--max-time")
        .arg("60")
        .arg(url)
        .output()
        .map_err(|e| io::Error::other(format!("执行 curl 失败: {e}")))?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "下载失败: status={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn toggle_geoip_forward(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    println!(
        "当前转发端口 CN 限制：{}",
        if config.geoip.forward.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    if config.geoip.forward.enabled {
        if !confirm("关闭转发端口 CN 限制? [y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
        config.geoip.forward.enabled = false;
    } else {
        if !Path::new(&config.geoip.cn4_file).exists() {
            println!(
                "WARN: cn4_file {} 不存在。启用后核心服务会跳过 GeoIP 规则生成，请先执行 '下载 / 更新 CN IP set'。",
                config.geoip.cn4_file
            );
        }
        if !confirm("启用转发端口 CN 限制? [y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
        config.geoip.enabled = true;
        config.geoip.forward.enabled = true;
    }
    save_toml_config(config_path, &config, "geoip.forward.update")?;
    audit_cli(
        config_path,
        "geoip.update",
        AuditResult::Ok,
        json!({
            "target": "forward",
            "enabled": config.geoip.forward.enabled,
        }),
    );
    println!(
        "转发端口 CN 限制已{}",
        if config.geoip.forward.enabled {
            "启用"
        } else {
            "禁用"
        }
    );
    print_config_saved_hint(config_path, "geoip.forward.update");
    Ok(MenuOutcome::Done)
}

fn toggle_geoip_ssh(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    println!(
        "当前 SSH CN 限制：{}",
        if config.geoip.ssh.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    if config.geoip.ssh.enabled {
        if !confirm("关闭 SSH CN 限制? [y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
        config.geoip.ssh.enabled = false;
    } else {
        println!("===== 安全警告 =====");
        println!("开启 SSH GeoIP 限制可能导致无法远程登录。");
        println!("规则仅允许：");
        println!("  - 中国大陆 IPv4 来源（@cn4 set）");
        if config.geoip.allow_lan && config.geoip.ssh.mode == "allow-cn-and-lan" {
            println!("  - LAN CIDR: {}", config.geoip.lan_cidrs.join(", "));
        }
        println!(
            "其他来源访问 SSH 端口 {} 将被 drop。",
            config.geoip.ssh.port
        );
        println!("请确认当前来源 IP 属于允许范围！");
        let confirm_text = prompt("如确认启用，请输入 CONFIRM（0/q 取消）: ")?;
        if confirm_text != "CONFIRM" {
            if !is_cancel(&confirm_text) {
                println!("确认文本不匹配，已取消启用。");
            }
            return Ok(MenuOutcome::Cancelled);
        }
        if !Path::new(&config.geoip.cn4_file).exists() {
            println!(
                "WARN: cn4_file {} 不存在。启用后核心服务会跳过 GeoIP 规则生成，请先执行 '下载 / 更新 CN IP set'。",
                config.geoip.cn4_file
            );
        }
        config.geoip.enabled = true;
        config.geoip.ssh.enabled = true;
    }
    save_toml_config(config_path, &config, "geoip.ssh.update")?;
    audit_cli(
        config_path,
        "geoip.update",
        AuditResult::Ok,
        json!({
            "target": "ssh",
            "enabled": config.geoip.ssh.enabled,
            "port": config.geoip.ssh.port,
        }),
    );
    println!(
        "SSH CN 限制已{}",
        if config.geoip.ssh.enabled {
            "启用"
        } else {
            "禁用"
        }
    );
    print_config_saved_hint(config_path, "geoip.ssh.update");
    Ok(MenuOutcome::Done)
}

fn set_geoip_ssh_port(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    println!("当前 SSH 端口：{}", config.geoip.ssh.port);
    let Some(port) = prompt_field("请输入新的 SSH 端口 (1-65535): ", parse_port)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    config.geoip.ssh.port = port;
    save_toml_config(config_path, &config, "geoip.ssh.port.update")?;
    println!("SSH 端口已保存为 {port}");
    print_config_saved_hint(config_path, "geoip.ssh.port.update");
    Ok(MenuOutcome::Done)
}

fn set_geoip_update_interval(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    println!(
        "当前 CN IP set 更新间隔：{} 小时",
        config.geoip.update_interval_hours
    );
    let Some(hours) = prompt_field(
        "请输入新的更新间隔（小时，最小 1）: ",
        |value| {
            value
                .parse::<std::num::NonZeroU64>()
                .map(std::num::NonZeroU64::get)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "更新间隔必须是正整数"))
        },
    )?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    config.geoip.update_interval_hours = hours;
    save_toml_config(config_path, &config, "geoip.update_interval.update")?;
    println!("CN IP set 更新间隔已保存为 {hours} 小时");
    print_config_saved_hint(config_path, "geoip.update_interval.update");
    Ok(MenuOutcome::Done)
}

pub(super) fn egress_control_menu(config_path: &str) -> Result<(), io::Error> {
    loop {
        show_egress_status(config_path);
        println!(
            r#"====================================
出口目标限制
====================================
1) 查看出口目标限制状态
2) 启用 / 禁用出口目标限制
3) 添加允许目标 IP / CIDR
4) 删除允许目标 IP / CIDR
5) 列出允许目标 IP / CIDR
0) 返回主菜单

提示：出口目标限制用于限制本机只能把转发流量转发到指定出口机或出口网段。
它不是来源 IP 白名单。"#
        );
        let choice = prompt("请选择操作: ")?;
        let outcome = match choice.trim() {
            "1" => {
                show_egress_status(config_path);
                MenuOutcome::Done
            }
            "2" => toggle_egress_control(config_path)?,
            "3" => add_egress_target(config_path)?,
            "4" => delete_egress_target(config_path)?,
            "5" => {
                list_egress_targets(config_path)?;
                MenuOutcome::Done
            }
            "quit" | "exit" => break,
            value if is_cancel(value) => break,
            value if is_menu_refresh_command(value) => break,
            "" => continue,
            _ => {
                println!("未知选项: {}", choice.trim());
                continue;
            }
        };
        if outcome == MenuOutcome::Done {
            wait_enter_to_return()?;
        }
    }
    Ok(())
}

fn show_egress_status(config_path: &str) {
    let config = match load_toml_config(config_path) {
        Ok(c) => c,
        Err(e) => {
            println!("读取配置失败: {e}");
            return;
        }
    };
    let egress = &config.egress_control;
    println!("====================================");
    println!("出口目标限制状态");
    println!("====================================");
    println!(
        "出口目标限制：{}",
        if egress.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!("模式：{}", egress.mode);
    if egress.allowed_target_cidrs.is_empty() {
        println!("允许目标：(空)");
    } else {
        println!("允许目标：");
        for (idx, cidr) in egress.allowed_target_cidrs.iter().enumerate() {
            println!("  {}) {cidr}", idx + 1);
        }
    }
    println!();
    for line in format_combined_policy_status(&config) {
        println!("{line}");
    }
}

fn toggle_egress_control(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    let now = config.egress_control.enabled;
    if now {
        if !confirm("关闭出口目标限制? [y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
        config.egress_control.enabled = false;
    } else {
        if config.egress_control.allowed_target_cidrs.is_empty() {
            println!("WARN: allowed_target_cidrs 为空。启用后所有转发规则将被跳过。");
        }
        if !confirm("启用出口目标限制? [y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
        config.egress_control.enabled = true;
    }
    save_toml_config(config_path, &config, "egress_control.update")?;
    audit_cli(
        config_path,
        "egress_control.update",
        AuditResult::Ok,
        json!({
            "enabled": config.egress_control.enabled,
            "allowed_target_cidrs": config.egress_control.allowed_target_cidrs.len(),
        }),
    );
    println!(
        "出口目标限制已{}",
        if config.egress_control.enabled {
            "启用"
        } else {
            "禁用"
        }
    );
    print_config_saved_hint(config_path, "egress_control.update");
    Ok(MenuOutcome::Done)
}

fn add_egress_target(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    let Some(value) = prompt_field("请输入 IP / CIDR: ", |value| {
        validate_access_entry(value)?;
        Ok(value.to_owned())
    })?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    if !config.egress_control.allowed_target_cidrs.contains(&value) {
        config
            .egress_control
            .allowed_target_cidrs
            .push(value.clone());
    }
    save_toml_config(config_path, &config, "egress.add")?;
    println!("已添加 {value}");
    print_config_saved_hint(config_path, "egress.add");
    Ok(MenuOutcome::Done)
}

fn delete_egress_target(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    if config.egress_control.allowed_target_cidrs.is_empty() {
        println!("当前没有允许目标");
        return Ok(MenuOutcome::Done);
    }
    for (idx, cidr) in config
        .egress_control
        .allowed_target_cidrs
        .iter()
        .enumerate()
    {
        println!("{}) {cidr}", idx + 1);
    }
    let targets = &mut config.egress_control.allowed_target_cidrs;
    let Some(index) = prompt_index("请输入要删除的编号: ", targets.len())? else {
        return Ok(MenuOutcome::Cancelled);
    };
    if !confirm(&format!("确认删除允许目标 {}？[y/N]: ", targets[index]))? {
        return Ok(MenuOutcome::Cancelled);
    }
    let removed = targets.remove(index);
    save_toml_config(config_path, &config, "egress.delete")?;
    println!("已删除 {removed}");
    print_config_saved_hint(config_path, "egress.delete");
    Ok(MenuOutcome::Done)
}

fn list_egress_targets(config_path: &str) -> Result<(), io::Error> {
    let config = load_toml_config(config_path)?;
    if config.egress_control.allowed_target_cidrs.is_empty() {
        println!("(空)");
    } else {
        for (idx, cidr) in config
            .egress_control
            .allowed_target_cidrs
            .iter()
            .enumerate()
        {
            println!("{}) {cidr}", idx + 1);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
