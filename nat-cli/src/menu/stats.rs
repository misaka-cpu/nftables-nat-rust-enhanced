//! 流量统计和规则配额。

use chrono::Local;
use nat_common::audit::AuditResult;
use nat_common::{
    NftCell, QuotaPeriod, StatsConfig, TrafficMode, format_cli_time_from_rfc3339_with, quota,
    stats as traffic_stats,
};
use std::io;
use std::path::Path;
use std::process::Command;

use super::rules::{format_rule, rule_status};
use super::{
    MenuOutcome, audit_cli, confirm, is_cancel, is_menu_refresh_command, load_toml_config,
    print_config_saved_hint, prompt, prompt_allow_zero, prompt_field, prompt_index,
    save_toml_config, wait_enter_to_return,
};

fn quota_used_text(reading: Option<&quota::RuleReading>) -> String {
    reading
        .map(|r| quota::format_bytes(r.used_bytes))
        .unwrap_or_else(|| "-".into())
}

pub(super) fn quota_brief(rule: &NftCell, reading: Option<&quota::RuleReading>) -> String {
    if !rule.quota_enabled() || rule.quota_bytes() == 0 {
        return "off".to_string();
    }
    let limit = rule.quota_bytes();
    format!(
        "{}/{} {}",
        quota_used_text(reading),
        quota::format_bytes(limit),
        rule.quota_period()
    )
}

fn show_stats(config_path: &str) {
    let config = load_toml_config(config_path).unwrap_or_default();
    let stats_config = config.stats;
    if stats_config.enabled {
        collect_stats_for_cli(&stats_config, config_path);
    }
    if !Path::new(&stats_config.data_file).exists() {
        println!("stats not initialized yet");
        return;
    }
    let state = traffic_stats::load_state(&stats_config.data_file);
    for line in format_stats_overview(&stats_config, &state) {
        println!("{line}");
    }
}

pub(super) fn stats_menu(config_path: &str) -> Result<(), io::Error> {
    loop {
        show_stats(config_path);
        println!(
            r#"====================================
Stats 流量统计
====================================
1) 刷新统计
2) 切换统计口径
3) 设置规则流量配额
4) 查看规则配额状态
5) 重置今日统计
6) 重置本月统计
0) 返回主菜单
===================================="#
        );
        let choice = prompt("请选择操作: ")?;
        match choice.trim() {
            "1" => {
                wait_enter_to_return()?;
                continue;
            }
            "2" => {
                if switch_traffic_mode(config_path)? {
                    wait_enter_to_return()?;
                }
            }
            "3" => {
                // 子动作返回 Cancelled 时（用户按 0 退出）不再要求按一次 Enter，
                // 避免「按 0 → 空白返回页 → 还要再按 Enter」的双确认体验。
                if set_rule_quota_interactive(config_path)? == MenuOutcome::Done {
                    wait_enter_to_return()?;
                }
            }
            "4" => {
                show_quota_status(config_path);
                wait_enter_to_return()?;
            }
            "5" | "6" => {
                let daily = choice.trim() == "5";
                let period = if daily { "今日" } else { "本月" };
                if !confirm(&format!("确认重置{period}统计？[y/N]: "))? {
                    continue;
                }
                reset_stats(config_path, daily, !daily)?;
                wait_enter_to_return()?;
            }
            "quit" | "exit" => break,
            value if is_cancel(value) || is_menu_refresh_command(value) => break,
            "" => continue,
            _ => {
                println!("未知选项: {}", choice.trim());
                wait_enter_to_return()?;
            }
        }
    }
    Ok(())
}

fn switch_traffic_mode(config_path: &str) -> Result<bool, io::Error> {
    let mut config = load_toml_config(config_path)?;
    println!("当前统计口径：{}", config.stats.traffic_mode);
    println!(
        r#"请选择新的统计口径：
1) both 双向 out + in，默认推荐
2) out 仅 client -> VPS -> target
3) in 仅 target -> VPS -> client
0) 取消"#
    );
    let modes = [TrafficMode::Both, TrafficMode::Out, TrafficMode::In];
    let Some(index) = prompt_index("请选择 [0/1/2/3]: ", modes.len())? else {
        return Ok(false);
    };
    config.stats.traffic_mode = modes[index];
    save_toml_config(config_path, &config, "stats.mode.update")?;
    println!("已保存统计口径到 {config_path}。");
    println!("后续新增流量将按新口径累计；历史 daily/monthly 不会自动重算。");
    println!("如需重新统计，请重置今日或本月统计。");
    print_config_saved_hint(config_path, "stats.mode.update");
    Ok(true)
}

fn set_rule_quota_interactive(config_path: &str) -> Result<MenuOutcome, io::Error> {
    let mut config = load_toml_config(config_path)?;
    if config.rules.is_empty() {
        println!("当前没有规则可配置 quota。");
        return Ok(MenuOutcome::Done);
    }
    if !config.stats.enabled {
        println!(
            "提示：stats.enabled=false，quota 依赖 Stats 才能生效。建议先在 Stats 子菜单启用。"
        );
    }
    let stats_state = traffic_stats::load_state(&config.stats.data_file);
    let readings = quota::rule_readings(&config.rules, &stats_state);
    for (idx, rule) in config.rules.iter().enumerate() {
        let label = match rule {
            NftCell::Drop { .. } => "[drop]".to_string(),
            _ => format_rule(rule),
        };
        let quota_str = if !rule.quota_enabled() || rule.quota_bytes() == 0 {
            "off".to_string()
        } else {
            format!(
                "{} {}",
                quota::format_bytes(rule.quota_bytes()),
                rule.quota_period()
            )
        };
        println!(
            "{}) [{}] {label}  quota: {quota_str}  used: {}",
            idx + 1,
            rule_status(rule),
            quota_used_text(readings[idx].as_ref())
        );
    }
    println!("0) 返回");
    let Some(rule_idx) = prompt_index("请选择规则编号: ", config.rules.len())? else {
        return Ok(MenuOutcome::Cancelled);
    };
    if matches!(config.rules[rule_idx], NftCell::Drop { .. }) {
        println!("Drop 规则不支持 quota。");
        return Ok(MenuOutcome::Done);
    }
    println!(
        r#"
1) 启用配额
2) 禁用配额
3) 设置配额大小
4) 设置周期 daily/monthly/total
0) 返回"#
    );
    let Some(action) = prompt_index("请选择: ", 4)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    match action {
        0 => {
            if config.rules[rule_idx].quota_bytes() == 0 {
                println!("警告：当前 quota_bytes=0，请先在 3) 设置配额大小。");
            }
            config.rules[rule_idx].set_quota_enabled(true);
        }
        1 => config.rules[rule_idx].set_quota_enabled(false),
        2 => {
            let Some(bytes) = prompt_allow_zero(
                "请输入配额，例如 100GB / 1TB / 500MiB / 107374182400（0 表示不限流量）: ",
                |raw| {
                    quota::parse_quota_bytes(raw)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
                },
            )?
            else {
                return Ok(MenuOutcome::Cancelled);
            };
            if bytes == 0 && !confirm("配额为 0 时不会限制流量，确认设为 0？[y/N]: ")?
            {
                return Ok(MenuOutcome::Cancelled);
            }
            config.rules[rule_idx].set_quota_bytes(bytes);
        }
        _ => {
            let Some(period) = prompt_field("请输入周期 [daily/monthly/total]: ", |raw| {
                match raw.to_ascii_lowercase().as_str() {
                    "daily" => Ok(QuotaPeriod::Daily),
                    "monthly" => Ok(QuotaPeriod::Monthly),
                    "total" => Ok(QuotaPeriod::Total),
                    _ => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "周期必须是 daily、monthly 或 total",
                    )),
                }
            })?
            else {
                return Ok(MenuOutcome::Cancelled);
            };
            config.rules[rule_idx].set_quota_period(period);
        }
    }
    save_toml_config(config_path, &config, "quota.config.update")?;
    let rule = &config.rules[rule_idx];
    audit_cli(
        config_path,
        "quota.config.update",
        AuditResult::Ok,
        serde_json::json!({
            "index": rule_idx,
            "rule_id": readings[rule_idx].as_ref().map(|reading| &reading.rule_id),
            "quota_enabled": rule.quota_enabled(),
            "quota_bytes": rule.quota_bytes(),
            "quota_period": rule.quota_period().to_string(),
        }),
    );
    println!("已保存。");
    print_config_saved_hint(config_path, "quota.config.update");
    Ok(MenuOutcome::Done)
}

fn show_quota_status(config_path: &str) {
    let config = match load_toml_config(config_path) {
        Ok(c) => c,
        Err(e) => {
            println!("读取配置失败: {e}");
            return;
        }
    };
    println!("====================================");
    println!("规则流量配额状态");
    println!("====================================");
    println!(
        "全局开关：{} 检查间隔：{}s 超额通知：{}",
        if config.quota.enabled {
            "enabled"
        } else {
            "disabled"
        },
        config.quota.check_interval_seconds,
        if config.quota.notify_on_exceeded {
            "on"
        } else {
            "off"
        }
    );
    println!("stats.enabled: {}", config.stats.enabled);
    if !config.stats.enabled {
        println!("提示：stats.enabled=false 时 quota 不会生效。");
    }
    let stats_state = traffic_stats::load_state(&config.stats.data_file);
    let quota_state = quota::QuotaState::load(&config.quota.state_file);
    let now = chrono::Utc::now();
    let usages = quota::compute_usages(&config.rules, &stats_state, now);
    if usages.is_empty() {
        println!("当前没有启用 quota 的规则。");
        return;
    }
    for usage in &usages {
        // 用 original_index 取真实规则状态；rule_id 是「启用规则序号」，不能直接当数组下标。
        let rule_state = config
            .rules
            .get(usage.original_index)
            .map(|r| if r.enabled() { "enabled" } else { "disabled" })
            .unwrap_or("?");
        let remaining = usage.limit_bytes.saturating_sub(usage.used_bytes);
        let last_notified = quota_state.notified.get(&usage.notify_key()).cloned();
        println!(
            "规则 {}  {} ({})  rule={}  period={} ({})",
            usage.original_index + 1,
            usage.rule_id,
            usage.label.as_deref().unwrap_or("-"),
            rule_state,
            usage.period,
            usage.period_key
        );
        println!(
            "  used={}  limit={}  remaining={}  exceeded={}",
            quota::format_bytes(usage.used_bytes),
            quota::format_bytes(usage.limit_bytes),
            quota::format_bytes(remaining),
            usage.exceeded()
        );
        if let Some(ts) = last_notified {
            println!(
                "  上次通知时间: {}",
                format_cli_time_from_rfc3339_with(&ts, &config.ui)
            );
        }
    }
}

fn reset_stats(config_path: &str, daily: bool, monthly: bool) -> Result<(), io::Error> {
    let config = load_toml_config(config_path)?;
    let mut state = traffic_stats::load_state(&config.stats.data_file);
    if daily {
        state.daily_total_bytes = 0;
        state.per_rule_daily_bytes.clear();
    }
    if monthly {
        state.monthly_total_bytes = 0;
        state.per_rule_monthly_bytes.clear();
    }
    traffic_stats::save_state(&config.stats.data_file, &state)?;
    println!("统计已重置。");
    Ok(())
}

fn collect_stats_for_cli(stats_config: &StatsConfig, config_path: &str) {
    let Ok(config) = load_toml_config(config_path) else {
        println!("无法读取配置，显示最近一次采集结果。");
        return;
    };
    let Ok(output) = Command::new("/usr/sbin/nft")
        .arg("-j")
        .arg("list")
        .arg("ruleset")
        .output()
    else {
        println!("无法读取 nft counters，显示最近一次采集结果。");
        return;
    };
    if !output.status.success() {
        println!("nft counters 读取失败，显示最近一次采集结果。");
        return;
    }
    let labels = traffic_stats::rule_labels_from_config(&config);
    let json = String::from_utf8_lossy(&output.stdout);
    if let Err(e) = traffic_stats::collect_from_nft_json_with_config(
        &stats_config.data_file,
        &json,
        &labels,
        Local::now().naive_local(),
        stats_config,
    ) {
        println!("采集 nft counters 失败，显示最近一次采集结果: {e}");
    }
}

pub(crate) fn format_stats_overview(
    stats_config: &StatsConfig,
    state: &traffic_stats::StatsState,
) -> Vec<String> {
    let mut lines = Vec::new();
    lines.extend(
        traffic_stats::traffic_mode_cli_description(stats_config.traffic_mode)
            .lines()
            .map(ToString::to_string),
    );
    lines.push(String::new());
    lines.push(format!(
        "今日流量: {}",
        traffic_stats::format_bytes(state.daily_total_bytes)
    ));
    lines.push(format!(
        "本月流量: {}",
        traffic_stats::format_bytes(state.monthly_total_bytes)
    ));
    lines.push(format!(
        "最近采集: {}",
        state
            .last_collect_time
            .clone()
            .unwrap_or_else(|| "-".to_string())
    ));
    if state.daily_total_bytes == 0 && !state.last_counters.is_empty() {
        lines.push(
            "提示：首次采集可能仅建立 baseline，后续新增流量会按 counter delta 计入统计。"
                .to_string(),
        );
    }
    if has_out_without_in(state) {
        lines.push(
            "提示：某些规则只有 out 增长、in 为 0，目标可能没有返回流量，或返回路径未经过本机。"
                .to_string(),
        );
    }
    lines.push("TOP 10 规则:".to_string());
    for (index, line) in format_stats_top10(state).iter().enumerate() {
        lines.push(format!("{}. {line}", index + 1));
    }
    lines
}

fn has_out_without_in(state: &traffic_stats::StatsState) -> bool {
    state.last_counters.iter().any(|(counter_id, out)| {
        let Some(rule_id) = counter_id.strip_suffix(":out") else {
            return false;
        };
        out.bytes > 0
            && state
                .last_counters
                .get(&format!("{rule_id}:in"))
                .map(|counter| counter.bytes == 0)
                .unwrap_or(true)
    })
}

pub(crate) fn format_stats_top10(state: &traffic_stats::StatsState) -> Vec<String> {
    let view = traffic_stats::state_to_view(&StatsConfig::default(), state);
    view.rules
        .into_iter()
        .take(10)
        .map(|rule| {
            format!(
                "{} - 今日 {} / 本月 {}",
                rule.label,
                traffic_stats::format_bytes(rule.daily_bytes),
                traffic_stats::format_bytes(rule.monthly_bytes)
            )
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
