//! 动态来源白名单的配置、刷新和状态展示。

use log::warn;
use nat_common::audit::AuditResult;
use nat_common::dynamic_whitelist::{self, DynamicWhitelistEvent, DynamicWhitelistState};
use nat_common::{
    AccessControlMode, DynamicWhitelistDomainConfig, TomlConfig, format_cli_time_from_rfc3339_with,
};
use serde_json::json;
use std::io;

use super::{
    MenuOutcome, audit_cli, confirm, is_cancel, is_menu_refresh_command, load_toml_config,
    print_config_saved_hint, prompt, prompt_field, prompt_index, save_toml_config,
    wait_enter_to_return,
};

pub(super) fn effective_source_count(sources: &io::Result<Vec<String>>) -> String {
    match sources {
        Ok(entries) => entries.len().to_string(),
        Err(e) => format!("未知（文件白名单读取失败：{e}）"),
    }
}

pub(super) fn dynamic_whitelist_menu(path: &str) -> Result<(), io::Error> {
    loop {
        let config = load_toml_config(path)?;
        let state = DynamicWhitelistState::load(&config.dynamic_whitelist.state_file);
        println!("====================================");
        println!("动态 DDNS 来源白名单");
        println!("====================================");
        for line in format_dynamic_whitelist_brief_lines(&config, &state) {
            println!("{line}");
        }
        println!(
            r#"1) 查看动态白名单状态
2) 添加 DDNS 白名单域名
3) 删除 DDNS 白名单域名
4) 启用 / 禁用某个 DDNS 域名
5) 设置刷新间隔
6) 手动刷新动态白名单
7) 查看详细解析结果
8) 设置 IPv4 CIDR 扩展模式
0) 返回上级菜单
===================================="#
        );
        let choice = prompt("请选择操作: ")?;
        let outcome = match choice.trim() {
            "1" => {
                show_dynamic_whitelist_status(&config);
                MenuOutcome::Done
            }
            "2" => add_dynamic_whitelist_domain_interactive(path, &config)?,
            "3" => delete_dynamic_whitelist_domain_interactive(path, &config)?,
            "4" => toggle_dynamic_whitelist_domain_interactive(path, &config)?,
            "5" => set_dynamic_whitelist_interval_interactive(path, &config)?,
            "6" => refresh_dynamic_whitelist_interactive(&config)?,
            "7" => {
                show_dynamic_whitelist_details(&config);
                MenuOutcome::Done
            }
            "8" => set_dynamic_whitelist_cidr_expand_interactive(path, &config)?,
            value if is_cancel(value) || is_menu_refresh_command(value) => break,
            "" => continue,
            _ => {
                println!("未知选项: {}", choice.trim());
                MenuOutcome::Done
            }
        };
        if outcome == MenuOutcome::Done {
            wait_enter_to_return()?;
        }
    }
    Ok(())
}

fn show_dynamic_whitelist_status(config: &TomlConfig) {
    let state = DynamicWhitelistState::load(&config.dynamic_whitelist.state_file);
    for line in format_dynamic_whitelist_status_lines(config, &state) {
        println!("{line}");
    }
}

/// 「动态 DDNS 来源白名单」子菜单默认摘要：只显示 dynamic_whitelist 自己的字段，
/// 不重复 access_control / GeoIP / egress / SNAT / MSS 的长段落，
/// 并按 mode / domains / current_ips 状态触发 1 条情境化提示。
pub(crate) fn format_dynamic_whitelist_brief_lines(
    config: &TomlConfig,
    state: &DynamicWhitelistState,
) -> Vec<String> {
    let dynamic_config = &config.dynamic_whitelist;
    let current_ips = dynamic_whitelist::current_ips_for_config(dynamic_config, state);
    let effective_sources = crate::dynamic_whitelist_effective_sources(dynamic_config, state);
    let stale_count = dynamic_whitelist::stale_count_for_config(dynamic_config, state);
    let ipv4_label = if dynamic_config.resolve_ipv4 {
        "enabled"
    } else {
        "disabled"
    };
    let ipv6_label = if dynamic_config.resolve_ipv6 {
        "enabled"
    } else {
        "disabled"
    };
    let mut lines = vec![
        "状态：".to_string(),
        format!("  enabled: {}", dynamic_config.enabled),
        "  生效条件: access_control.mode = whitelist".to_string(),
        format!("  domains: {}", dynamic_config.domains.len()),
        format!("  file_sources: {}", dynamic_config.file_sources.len()),
        format!("  raw IPs: {}", current_ips.len()),
        format!(
            "  effective sources: {}",
            effective_source_count(&effective_sources)
        ),
        format!("  stale: {stale_count}"),
        format!(
            "  refresh interval: {}s",
            dynamic_config.refresh_interval_seconds
        ),
        format!("  IPv4: {ipv4_label}"),
        format!("  IPv6: {ipv6_label}"),
        format!(
            "  IPv4 CIDR 扩展: {}",
            format_cidr_expand_label(dynamic_config.cidr_expand_ipv4)
        ),
        format!("  state: {}", dynamic_config.state_file),
        String::new(),
        "说明：".to_string(),
        "  这是\"来源 IP 动态白名单\"，不是目标 IP 限制。".to_string(),
        "  只有 access_control.mode = whitelist 时，域名和文件来源才会参与放行。".to_string(),
        String::new(),
    ];
    if dynamic_config.enabled && config.access_control.mode != AccessControlMode::Whitelist {
        lines.push(format!(
            "提示：当前 access_control.mode = {}，动态白名单只会解析和显示状态，不参与来源放行。",
            config.access_control.mode
        ));
    }
    if dynamic_config.enabled
        && dynamic_config.domains.is_empty()
        && dynamic_config.file_sources.is_empty()
    {
        lines.push("提示：动态白名单已启用，但还没有配置 DDNS 域名。".to_string());
    }
    if dynamic_config.enabled
        && config.access_control.mode == AccessControlMode::Whitelist
        && effective_sources.is_ok_and(|entries| entries.is_empty())
    {
        lines.push(
            "警告：当前没有可用动态白名单 IP。若静态白名单也为空，可能导致所有来源被拒绝。"
                .to_string(),
        );
    }
    lines
}

pub(crate) fn format_dynamic_whitelist_status_lines(
    config: &TomlConfig,
    state: &DynamicWhitelistState,
) -> Vec<String> {
    let dynamic_config = &config.dynamic_whitelist;
    let current_ips = dynamic_whitelist::current_ips_for_config(dynamic_config, state);
    let effective_sources = crate::dynamic_whitelist_effective_sources(dynamic_config, state);
    let stale_count = dynamic_whitelist::stale_count_for_config(dynamic_config, state);
    let latest_success = dynamic_whitelist::latest_success_at_for_config(dynamic_config, state)
        .map(|time| format_cli_time_from_rfc3339_with(&time, &config.ui))
        .unwrap_or_else(|| "(none)".to_string());
    let mut lines = Vec::new();
    lines.push("动态 DDNS 来源白名单状态".to_string());
    lines.push(format!("enabled: {}", dynamic_config.enabled));
    lines.push(format!(
        "refresh_interval_seconds: {}",
        dynamic_config.refresh_interval_seconds
    ));
    lines.push(format!("resolve_ipv4: {}", dynamic_config.resolve_ipv4));
    lines.push(format!("resolve_ipv6: {}", dynamic_config.resolve_ipv6));
    lines.push(format!(
        "use_last_good_on_dns_failure: {}",
        dynamic_config.use_last_good_on_dns_failure
    ));
    lines.push(format!(
        "notify_on_change: {}",
        dynamic_config.notify_on_change
    ));
    lines.push(format!(
        "cidr_expand_ipv4: {}",
        format_cidr_expand_label(dynamic_config.cidr_expand_ipv4)
    ));
    lines.push(format!("state file path: {}", dynamic_config.state_file));
    lines.push(format!("domains 数量: {}", dynamic_config.domains.len()));
    lines.push(format!(
        "file_sources 数量: {}",
        dynamic_config.file_sources.len()
    ));
    lines.push(format!("当前 raw IP 数量: {}", current_ips.len()));
    lines.push(format!(
        "当前 effective sources 数量: {}",
        effective_source_count(&effective_sources)
    ));
    lines.push(format!("stale 数量: {stale_count}"));
    lines.push(format!("最近成功解析时间: {latest_success}"));
    lines.push(format!(
        "access_control mode: {}",
        config.access_control.mode
    ));
    if dynamic_config.enabled && config.access_control.mode != AccessControlMode::Whitelist {
        lines.push(
            "提示：dynamic_whitelist 已配置，但 access_control 未启用 whitelist 模式，因此不会限制来源。"
                .to_string(),
        );
    }
    if dynamic_config.enabled
        && config.access_control.mode == AccessControlMode::Whitelist
        && config.access_control.entries.is_empty()
        && effective_sources.is_ok_and(|entries| entries.is_empty())
    {
        lines.push(
            "WARN：当前动态白名单没有可用 IP，且静态白名单为空；来源白名单为空时所有来源可能被拒绝。"
                .to_string(),
        );
    }
    lines.push(
        "说明：dynamic_whitelist 限制谁能访问入口；egress_control 限制本机能转发到哪里；GeoIP 是来源地区限制。"
            .to_string(),
    );
    lines.push(
        "说明：dynamic_whitelist 不是目标 IP 限制，不会改变目标 DDNS / last-good 解析。"
            .to_string(),
    );
    lines
}

fn parse_source_ddns_name(value: &str) -> io::Result<String> {
    if value.is_empty()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "名称不能为空，且只能包含 ASCII 字母、数字、下划线、短横线或点",
        ));
    }
    Ok(value.to_string())
}

fn parse_new_source_domain(config: &TomlConfig, name: &str, domain: &str) -> io::Result<String> {
    nat_common::validate_dynamic_whitelist_domain(domain)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if config
        .dynamic_whitelist
        .domains
        .iter()
        .any(|entry| entry.name == name && entry.domain == domain)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "同名同域的 DDNS 来源已存在，可返回后选择 4 启用或禁用该来源。",
        ));
    }
    Ok(domain.to_string())
}

fn add_dynamic_whitelist_domain_interactive(
    path: &str,
    config: &TomlConfig,
) -> io::Result<MenuOutcome> {
    let Some(name) = prompt_field("请输入来源 DDNS 名称 name: ", parse_source_ddns_name)?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(domain) = prompt_field("请输入 DDNS 域名 domain: ", |value| {
        parse_new_source_domain(config, &name, value)
    })?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(enabled) = prompt_bool_default("是否启用该域名? [Y/n]: ", true)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let entry = DynamicWhitelistDomainConfig {
        name,
        domain,
        enabled,
    };
    let mut updated = config.clone();
    updated.dynamic_whitelist.domains.push(entry.clone());
    updated
        .dynamic_whitelist
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    save_toml_config(path, &updated, "dynamic_whitelist.domain.add")?;
    audit_cli(
        path,
        "dynamic_whitelist.config.update",
        AuditResult::Ok,
        json!({
            "reason": "dynamic_whitelist.domain.add",
            "name": entry.name,
            "domain": entry.domain,
            "enabled": entry.enabled,
        }),
    );
    println!("DDNS 来源白名单域名已添加。");
    if !updated.dynamic_whitelist.enabled {
        println!("提示：dynamic_whitelist.enabled=false，当前不会定期解析动态白名单。");
    }
    if updated.access_control.mode != AccessControlMode::Whitelist {
        println!("提示：access_control 未启用 whitelist 模式，动态来源白名单不会参与来源放行。");
    }
    print_config_saved_hint(path, "dynamic_whitelist.domain.add");
    Ok(MenuOutcome::Done)
}

fn delete_dynamic_whitelist_domain_interactive(
    path: &str,
    config: &TomlConfig,
) -> io::Result<MenuOutcome> {
    let domains = &config.dynamic_whitelist.domains;
    print_dynamic_whitelist_domains(config);
    if domains.is_empty() {
        return Ok(MenuOutcome::Done);
    }
    let Some(index) = prompt_index("请输入要删除的 DDNS 域名编号: ", domains.len())?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    let domain = &domains[index];
    if !confirm(&format!(
        "确认删除 DDNS 来源 {}（{}）？[y/N]: ",
        domain.name, domain.domain
    ))? {
        return Ok(MenuOutcome::Cancelled);
    }
    let mut updated = config.clone();
    let removed = updated.dynamic_whitelist.domains.remove(index);
    save_toml_config(path, &updated, "dynamic_whitelist.domain.delete")?;
    audit_cli(
        path,
        "dynamic_whitelist.config.update",
        AuditResult::Ok,
        json!({
            "reason": "dynamic_whitelist.domain.delete",
            "name": removed.name,
            "domain": removed.domain,
        }),
    );
    prune_dynamic_whitelist_state_after_domain_delete(path, &updated);
    println!("DDNS 来源白名单域名已删除。");
    print_config_saved_hint(path, "dynamic_whitelist.domain.delete");
    Ok(MenuOutcome::Done)
}

fn toggle_dynamic_whitelist_domain_interactive(
    path: &str,
    config: &TomlConfig,
) -> io::Result<MenuOutcome> {
    let domains = &config.dynamic_whitelist.domains;
    print_dynamic_whitelist_domains(config);
    if domains.is_empty() {
        return Ok(MenuOutcome::Done);
    }
    let Some(index) = prompt_index("请输入要启用/禁用的 DDNS 域名编号: ", domains.len())?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    let mut updated = config.clone();
    let entry = &mut updated.dynamic_whitelist.domains[index];
    entry.enabled = !entry.enabled;
    let name = entry.name.clone();
    let domain = entry.domain.clone();
    let enabled = entry.enabled;
    save_toml_config(path, &updated, "dynamic_whitelist.domain.toggle")?;
    audit_cli(
        path,
        "dynamic_whitelist.config.update",
        AuditResult::Ok,
        json!({
            "reason": "dynamic_whitelist.domain.toggle",
            "name": name,
            "domain": domain,
            "enabled": enabled,
        }),
    );
    println!("DDNS 来源白名单域名状态已更新：enabled={enabled}");
    print_config_saved_hint(path, "dynamic_whitelist.domain.toggle");
    Ok(MenuOutcome::Done)
}

fn set_dynamic_whitelist_interval_interactive(
    path: &str,
    config: &TomlConfig,
) -> io::Result<MenuOutcome> {
    println!(
        "当前动态来源白名单刷新间隔: {} 秒",
        config.dynamic_whitelist.refresh_interval_seconds
    );
    let Some(interval) = prompt_field(
        "请输入新的 refresh_interval_seconds（建议 >= 300）: ",
        |value| {
            let interval = value.parse::<u64>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "刷新间隔必须是正整数秒")
            })?;
            let mut candidate = config.dynamic_whitelist.clone();
            candidate.refresh_interval_seconds = interval;
            candidate
                .validate()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            Ok(interval)
        },
    )?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    let mut updated = config.clone();
    updated.dynamic_whitelist.refresh_interval_seconds = interval;
    save_toml_config(path, &updated, "dynamic_whitelist.interval.update")?;
    audit_cli(
        path,
        "dynamic_whitelist.config.update",
        AuditResult::Ok,
        json!({
            "reason": "dynamic_whitelist.interval.update",
            "refresh_interval_seconds": interval,
        }),
    );
    println!("动态来源白名单刷新间隔已更新。");
    print_config_saved_hint(path, "dynamic_whitelist.interval.update");
    Ok(MenuOutcome::Done)
}

fn set_dynamic_whitelist_cidr_expand_interactive(
    path: &str,
    config: &TomlConfig,
) -> io::Result<MenuOutcome> {
    let current = config.dynamic_whitelist.cidr_expand_ipv4;
    println!(
        "当前 IPv4 CIDR 扩展模式: {}",
        format_cidr_expand_label(current)
    );
    println!("可选模式：");
    println!("  1) /32 精确 IP，推荐，默认");
    println!("  2) /24 宽松网段，适合手机/家宽 IP 经常在同一 C 段变化，但会扩大白名单范围");
    let Some(target) = prompt_field("请选择新的扩展模式 [1/2]: ", |value| match value {
        "1" => Ok(32),
        "2" => Ok(24),
        "" => Ok(current),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "请选择 1 或 2")),
    })?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    if target == current {
        println!("当前已是 {}，无需修改。", format_cidr_expand_label(current));
        return Ok(MenuOutcome::Done);
    }
    if target == 24 {
        println!();
        println!("警告：/24 会把 1.2.3.4 扩展为 1.2.3.0/24，最多放宽到 256 个 IPv4 地址。");
        println!("这会降低来源白名单精度。只建议在你确认运营商出口经常在同一 /24 内变化时使用。");
        if !confirm("确认启用 /24 扩展？[y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
    }
    let mut updated = config.clone();
    updated.dynamic_whitelist.cidr_expand_ipv4 = target;
    updated
        .dynamic_whitelist
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    save_toml_config(path, &updated, "dynamic_whitelist.cidr_expand.update")?;
    audit_cli(
        path,
        "dynamic_whitelist.cidr_expand.update",
        AuditResult::Ok,
        json!({
            "reason": "dynamic_whitelist.cidr_expand.update",
            "old_cidr_expand_ipv4": current,
            "new_cidr_expand_ipv4": target,
        }),
    );
    println!(
        "IPv4 CIDR 扩展模式已更新：{} -> {}。",
        format_cidr_expand_label(current),
        format_cidr_expand_label(target)
    );
    println!("该配置会影响来源白名单生成，nat.service 将在检测周期内通过 safe apply 应用。");
    print_config_saved_hint(path, "dynamic_whitelist.cidr_expand.update");
    Ok(MenuOutcome::Done)
}

fn refresh_dynamic_whitelist_interactive(config: &TomlConfig) -> io::Result<MenuOutcome> {
    println!("手动刷新只会解析 DDNS 来源白名单并更新 state，不会直接执行 nft -f。");
    println!("nat.service 下个周期会通过安全 apply 流程应用规则变化。");
    if !config.dynamic_whitelist.enabled {
        println!("dynamic_whitelist.enabled=false，已跳过手动刷新。");
        return Ok(MenuOutcome::Done);
    }
    if config.dynamic_whitelist.domains.is_empty() {
        println!("dynamic_whitelist.domains 为空，没有需要解析的来源 DDNS。");
        return Ok(MenuOutcome::Done);
    }
    if !confirm("确认立即解析 enabled DDNS domains? [y/N]: ")? {
        return Ok(MenuOutcome::Cancelled);
    }
    let previous = DynamicWhitelistState::load(&config.dynamic_whitelist.state_file);
    let result = crate::refresh_dynamic_whitelist(
        &config.dynamic_whitelist,
        &config.dns,
        &config.audit,
        &config.telegram,
        &previous,
        chrono::Utc::now(),
        "dynamic_whitelist.cli.refresh",
    );
    for line in format_dynamic_whitelist_refresh_result_lines(&result.events) {
        println!("{line}");
    }
    let current_ips =
        dynamic_whitelist::current_ips_for_config(&config.dynamic_whitelist, &result.state);
    println!("当前动态来源白名单 IP 数量: {}", current_ips.len());
    if config.access_control.mode != AccessControlMode::Whitelist {
        println!("提示：access_control 未启用 whitelist 模式，解析结果暂不会参与来源放行。");
    }
    Ok(MenuOutcome::Done)
}

fn format_dynamic_whitelist_refresh_result_lines(events: &[DynamicWhitelistEvent]) -> Vec<String> {
    if events.is_empty() {
        return vec!["没有产生解析事件。".to_string()];
    }
    let mut lines = Vec::new();
    for event in events {
        match event {
            DynamicWhitelistEvent::ResolveSuccess {
                name,
                domain,
                ips,
                effective_sources,
                cidr_expand_ipv4,
                changed,
                ..
            } => lines.push(format!(
                "OK {name} ({domain}) raw={} effective={} /{cidr_expand_ipv4} changed={changed}",
                format_cli_ip_list(ips),
                format_cli_ip_list(effective_sources)
            )),
            DynamicWhitelistEvent::ResolveFail {
                name,
                domain,
                error,
                using_last_good,
            } => lines.push(format!(
                "WARN {name} ({domain}) DNS 失败: {error}; using_last_good={using_last_good}"
            )),
            DynamicWhitelistEvent::StalePruned {
                name,
                old_domain,
                new_domain,
            } => lines.push(format!(
                "WARN {name} domain changed {old_domain} -> {new_domain}; old last-good ignored"
            )),
            DynamicWhitelistEvent::Change {
                name,
                domain,
                old_ips,
                new_ips,
                old_effective_sources,
                new_effective_sources,
                cidr_expand_ipv4,
            } => lines.push(format!(
                "CHANGE {name} ({domain}) /{cidr_expand_ipv4} raw {} -> {}; sources {} -> {}",
                format_cli_ip_list(old_ips),
                format_cli_ip_list(new_ips),
                format_cli_ip_list(old_effective_sources),
                format_cli_ip_list(new_effective_sources),
            )),
        }
    }
    lines
}

fn show_dynamic_whitelist_details(config: &TomlConfig) {
    let state = DynamicWhitelistState::load(&config.dynamic_whitelist.state_file);
    for line in format_dynamic_whitelist_detail_lines(config, &state) {
        println!("{line}");
    }
}

pub(crate) fn format_dynamic_whitelist_detail_lines(
    config: &TomlConfig,
    state: &DynamicWhitelistState,
) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("动态 DDNS 来源白名单详细解析结果".to_string());
    lines.push(format!(
        "cidr_expand_ipv4: {}",
        format_cidr_expand_label(config.dynamic_whitelist.cidr_expand_ipv4)
    ));
    if !config.dynamic_whitelist.file_sources.is_empty() {
        lines.push(format!(
            "文件路径: {}",
            config.dynamic_whitelist.file_sources.join(", ")
        ));
        if config.dynamic_whitelist.enabled {
            match dynamic_whitelist::file_sources_for_config(&config.dynamic_whitelist) {
                Ok(entries) => lines.push(format!(
                    "文件来源（去重后 {} 条）: {}",
                    entries.len(),
                    format_cli_ip_list(&entries)
                )),
                Err(e) => lines.push(format!("文件白名单读取失败：{e}")),
            }
        } else {
            lines.push("动态白名单未启用，未读取文件来源。".to_string());
        }
    }
    if config.dynamic_whitelist.domains.is_empty() {
        lines.push("  (domains empty)".to_string());
        return lines;
    }
    for (index, domain) in config.dynamic_whitelist.domains.iter().enumerate() {
        let state_entry = state.find_domain_state(&domain.name, &domain.domain);
        lines.push(format!("{}) name: {}", index + 1, domain.name));
        lines.push(format!("   domain: {}", domain.domain));
        lines.push(format!("   enabled: {}", domain.enabled));
        let raw_ips_display = state_entry
            .map(|state| {
                if !state.raw_ips.is_empty() {
                    format_cli_ip_list(&state.raw_ips)
                } else {
                    format_cli_ip_list(&state.current_ips)
                }
            })
            .unwrap_or_else(|| "(empty)".to_string());
        let current_ips = state_entry
            .filter(|_| domain.enabled)
            .map(|state| {
                dynamic_whitelist::current_ips_for_domain(&config.dynamic_whitelist, state)
            })
            .unwrap_or_default();
        let sources = dynamic_whitelist::expand_effective_sources(
            &current_ips,
            config.dynamic_whitelist.cidr_expand_ipv4,
        );
        lines.push(format!("   raw_ips: {raw_ips_display}"));
        lines.push(format!(
            "   effective_sources: {}",
            format_cli_ip_list(&sources)
        ));
        lines.push(format!(
            "   current_ips: {}",
            format_cli_ip_list(&current_ips)
        ));
        lines.push(format!(
            "   last_good_ips: {}",
            state_entry
                .map(|state| format_cli_ip_list(&state.last_good_ips))
                .unwrap_or_else(|| "(empty)".to_string())
        ));
        lines.push(format!(
            "   stale: {}",
            state_entry.map(|state| state.stale).unwrap_or(false)
        ));
        lines.push(format!(
            "   resolved_at: {}",
            state_entry
                .and_then(|state| state.resolved_at.as_deref())
                .map(|time| format_cli_time_from_rfc3339_with(time, &config.ui))
                .unwrap_or_else(|| "(none)".to_string())
        ));
        lines.push(format!(
            "   error: {}",
            state_entry
                .and_then(|state| state.error.as_deref())
                .unwrap_or("(none)")
        ));
    }
    lines
}

/// 把 `cidr_expand_ipv4` 转换为用户可读的中文标签。
fn format_cidr_expand_label(value: u8) -> String {
    match value {
        24 => "/24 宽松网段".to_string(),
        32 => "/32 精确 IP（默认）".to_string(),
        other => format!("/{other}（非法值）"),
    }
}

fn print_dynamic_whitelist_domains(config: &TomlConfig) {
    if config.dynamic_whitelist.domains.is_empty() {
        println!("  (empty)");
        return;
    }
    for (index, domain) in config.dynamic_whitelist.domains.iter().enumerate() {
        println!(
            "{}) name={} domain={} enabled={}",
            index + 1,
            domain.name,
            domain.domain,
            domain.enabled
        );
    }
}

fn prompt_bool_default(label: &str, default: bool) -> io::Result<Option<bool>> {
    prompt_field(label, |raw| match raw {
        "" => Ok(default),
        "y" | "Y" | "yes" | "YES" => Ok(true),
        "n" | "N" | "no" | "NO" => Ok(false),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "请输入 y 或 n")),
    })
}

fn prune_dynamic_whitelist_state_after_domain_delete(path: &str, config: &TomlConfig) {
    let mut state = DynamicWhitelistState::load(&config.dynamic_whitelist.state_file);
    let result = state.prune_for_config(&config.dynamic_whitelist);
    if !result.changed {
        return;
    }
    match state.save(&config.dynamic_whitelist.state_file) {
        Ok(()) => audit_cli(
            path,
            "dynamic_whitelist.prune",
            AuditResult::Ok,
            json!({
                "before": result.before,
                "after": result.after,
                "removed": result.removed,
                "file": config.dynamic_whitelist.state_file,
            }),
        ),
        Err(e) => {
            warn!(
                "dynamic whitelist state prune 写入失败 ({}): {e}",
                config.dynamic_whitelist.state_file
            );
            audit_cli(
                path,
                "dynamic_whitelist.prune",
                AuditResult::Warn,
                json!({
                    "before": result.before,
                    "after": result.after,
                    "removed": result.removed,
                    "file": config.dynamic_whitelist.state_file,
                    "error": e.to_string(),
                }),
            );
        }
    }
}

fn format_cli_ip_list(ips: &[String]) -> String {
    if ips.is_empty() {
        "(empty)".to_string()
    } else {
        ips.join(", ")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
