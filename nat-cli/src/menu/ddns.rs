//! 目标 DDNS 的状态查询和手动刷新。

use chrono::Local;
use nat_common::audit::AuditResult;
use nat_common::last_good::{self, LastGoodState};
use nat_common::{Args, DdnsConfig, TomlConfig, format_cli_time_with};
use serde_json::json;
use std::io;

use super::{MenuOutcome, audit_cli, confirm, load_toml_config};

pub(super) fn refresh_ddns_interactive(
    path: &str,
    last_manual_refresh: &mut Option<chrono::DateTime<Local>>,
) -> io::Result<MenuOutcome> {
    let config = load_toml_config(path)?;
    show_ddns_status(&config.ddns, *last_manual_refresh);
    for line in target_ddns_status(&config) {
        println!("{line}");
    }
    if !confirm("手动刷新会重新解析域名并通过安全应用流程执行 nft。确认继续? [y/N]: ")?
    {
        return Ok(MenuOutcome::Cancelled);
    }
    let args = Args {
        menu: false,
        compatible_config_file: None,
        toml: Some(path.to_string()),
        check_only: false,
        output_script: None,
    };
    audit_cli(
        path,
        "ddns.refresh",
        AuditResult::Info,
        json!({"trigger": "cli"}),
    );
    if let Err(e) = crate::refresh_once(&args) {
        if e.to_string().contains("resolved fake-ip") {
            println!("解析结果为 fake-ip，已拒绝应用");
        }
        return Err(e);
    }
    let now = Local::now();
    *last_manual_refresh = Some(now);
    println!("手动刷新完成，时间: {}", format_time(Some(now)));
    for line in target_ddns_status(&config) {
        println!("{line}");
    }
    Ok(MenuOutcome::Done)
}

fn show_ddns_status(config: &DdnsConfig, last_manual_refresh: Option<chrono::DateTime<Local>>) {
    println!(
        "当前 DDNS 自动刷新间隔: {} 秒",
        config.refresh_interval_seconds
    );
    if config.refresh_interval_seconds < 60 {
        println!("提示：当前间隔低于 60 秒，仅建议测试使用。");
    }
    println!("本次会话上次手动刷新: {}", format_time(last_manual_refresh));
}

fn target_ddns_status(config: &TomlConfig) -> Vec<String> {
    let targets = last_good::identities_from_rules(&config.rules);
    if targets.is_empty() {
        return vec!["当前没有已启用的目标域名规则".to_string()];
    }
    if !config.last_good.enabled {
        return vec!["last_good 已关闭，未记录目标域名解析状态".to_string()];
    }
    let mut state = match LastGoodState::try_load(&config.last_good.file) {
        Ok(state) => state,
        Err(e) => return vec![format!("无法读取目标域名解析状态: {e}")],
    };
    // 在内存中按现有规则匹配旧版无 rule_key 的缓存，不写回文件。
    state.prune_stale_rules(&targets);
    let mut lines = vec!["目标域名上次刷新结果（仅显示解析状态，不代表已应用）".to_string()];
    for target in targets {
        let cached = state.lookup_by_key(&target.rule_key);
        let last_success = cached.map(|rule| rule.last_resolved_at);
        let (ip, success, failures) = match state.ddns.get(&target.rule_key) {
            Some(status) => {
                let ip = match &status.current_ip {
                    Some(ip) if status.consecutive_failures > 0 => format!("{ip}（缓存回退）"),
                    Some(ip) => ip.clone(),
                    None => "无可用 IP".to_string(),
                };
                (
                    ip,
                    status.last_success_at.or(last_success),
                    status.consecutive_failures.to_string(),
                )
            }
            None => (
                cached
                    .map(|rule| format!("{}（仅旧缓存）", rule.last_good_ip))
                    .unwrap_or_else(|| "未记录".to_string()),
                last_success,
                "未记录".to_string(),
            ),
        };
        let time = success
            .map(|ts| format_cli_time_with(ts, &config.ui))
            .unwrap_or_else(|| "未记录".to_string());
        lines.push(format!(
            "  {} {}  当前 IP: {ip}  上次解析成功: {time}  连续失败: {failures}",
            target.rule_id, target.domain
        ));
    }
    lines
}

fn format_time(time: Option<chrono::DateTime<Local>>) -> String {
    time.map(|time| time.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "尚未手动刷新".to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
