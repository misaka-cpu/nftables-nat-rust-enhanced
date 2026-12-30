//! 转发规则列表、策略摘要和当前 nft 规则。

use nat_common::last_good::LastGoodState;
use nat_common::{
    AccessControlMode, NftCell, SnatMode, TomlConfig, format_cli_time_with, forward_test, quota,
    stats as traffic_stats,
};
use std::io;
use std::process::Command;

use super::network::render_global_diagnostics_lines;
use super::rules::{rule_status, snat_ip_display};
use super::stats::quota_brief;
use super::{enabled_label, is_cancel, is_menu_refresh_command, load_toml_config, prompt};

pub(super) fn show_rules(path: &str) -> Result<(), io::Error> {
    let config = load_toml_config(path)?;
    let stats_state = traffic_stats::load_state(&config.stats.data_file);
    let last_good_state = LastGoodState::load(&config.last_good.file);
    let resolutions: Vec<Option<String>> = config
        .rules
        .iter()
        .enumerate()
        .map(|(idx, rule)| {
            forward_test::rule_to_testable_rule(idx, rule).and_then(|t| t.resolved_ip)
        })
        .collect();
    for line in render_rules_default_lines(&config, &resolutions, &stats_state, &last_good_state) {
        println!("{line}");
    }
    println!();
    println!("提示：输入 d 查看详细诊断 / 按 Enter 返回主菜单");
    loop {
        let choice = prompt("> ")?;
        match choice.trim() {
            "" => return Ok(()),
            value if is_cancel(value) => return Ok(()),
            value if is_menu_refresh_command(value) => return Ok(()),
            "d" | "D" => {
                println!();
                for line in render_global_diagnostics_lines(&config) {
                    println!("{line}");
                }
                println!();
            }
            other => {
                println!("未识别的输入 {other:?}。请输入 d 查看详细诊断，或按 Enter 返回主菜单。");
            }
        }
    }
}

/// 渲染「查看当前转发规则」默认页面：每条规则的核心字段 + 一行组合策略摘要 + 一行 last-good 摘要。
/// 不包含完整组合策略说明、也不展开 last-good 每条规则，这些通过 d/l/p 二级入口或高级菜单查看。
pub(crate) fn render_rules_default_lines(
    config: &TomlConfig,
    resolutions: &[Option<String>],
    stats_state: &nat_common::stats::StatsState,
    last_good_state: &LastGoodState,
) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "全局转发：{}",
        enabled_label(config.global.enabled)
    ));
    if !config.global.enabled {
        lines.push("当前不会生成转发规则。规则配置仍保留。".to_string());
    }
    lines.push(String::new());
    if config.rules.is_empty() {
        lines.push("当前没有转发规则".to_string());
    } else {
        let readings = quota::rule_readings(&config.rules, stats_state);
        for (index, rule) in config.rules.iter().enumerate() {
            let resolved = resolutions.get(index).and_then(|x| x.as_deref());
            let rule_lines =
                format_rule_core_lines(index, rule, resolved, config, readings[index].as_ref());
            for line in rule_lines {
                lines.push(line);
            }
        }
    }
    lines.push(String::new());
    lines.push(combined_policy_summary(config));
    lines.push(last_good_summary(config, last_good_state));
    lines
}

/// 单条规则的核心信息：第一行包含 index / 状态 / type / sport / target / resolved_ip / dport /
/// protocol / ip_version；第二行附加 access_control / quota / egress 命中（按需）。
fn format_rule_core_lines(
    index: usize,
    rule: &NftCell,
    resolved: Option<&str>,
    config: &TomlConfig,
    reading: Option<&quota::RuleReading>,
) -> Vec<String> {
    let mut out = Vec::new();
    let status = rule_status(rule);
    let number = index + 1;
    match rule {
        NftCell::Single {
            sport,
            dport,
            domain,
            protocol,
            ip_version,
            ..
        } => {
            let resolved_str = resolved_display(domain, resolved);
            out.push(format!(
                "{number}) [{status}] type=single sport={sport} target={domain} (resolved={resolved_str}) dport={dport} protocol={protocol} ip_version={ip_version} snat_ip={}",
                snat_ip_display(rule)
            ));
        }
        NftCell::Range {
            port_start,
            port_end,
            domain,
            protocol,
            ip_version,
            ..
        } => {
            let resolved_str = resolved_display(domain, resolved);
            out.push(format!(
                "{number}) [{status}] type=range sport={port_start}-{port_end} target={domain} (resolved={resolved_str}) dport={port_start}-{port_end} protocol={protocol} ip_version={ip_version} snat_ip={}",
                snat_ip_display(rule)
            ));
        }
        NftCell::Redirect {
            src_port,
            src_port_end,
            dst_port,
            protocol,
            ip_version,
            ..
        } => {
            let sport = src_port_end
                .map(|end| format!("{src_port}-{end}"))
                .unwrap_or_else(|| src_port.to_string());
            out.push(format!(
                "{number}) [{status}] type=redirect sport={sport} target=localhost dport={dst_port} protocol={protocol} ip_version={ip_version}"
            ));
        }
        NftCell::Drop { comment, .. } => {
            let c = comment.as_deref().unwrap_or("-");
            out.push(format!("{number}) [{status}] type=drop comment={c}"));
            return out;
        }
    }

    let mut extras: Vec<String> = Vec::new();
    extras.push(format!("access_control={}", config.access_control.mode));
    extras.push(format!("quota={}", quota_brief(rule, reading)));
    if let Some(label) = egress_brief(rule, resolved, config) {
        extras.push(label);
    }
    out.push(format!("   {}", extras.join("  ")));
    out
}

fn resolved_display(target: &str, resolved: Option<&str>) -> String {
    match resolved {
        Some(ip) => ip.to_string(),
        None => {
            if target.parse::<std::net::IpAddr>().is_ok() {
                target.to_string()
            } else {
                "解析失败或暂不可用".to_string()
            }
        }
    }
}

fn egress_brief(rule: &NftCell, resolved: Option<&str>, config: &TomlConfig) -> Option<String> {
    if !config.egress_control.enabled {
        return None;
    }
    if matches!(rule, NftCell::Drop { .. } | NftCell::Redirect { .. }) {
        return None;
    }
    match resolved {
        Some(ip) => {
            let allowed = config.egress_control.allows_ip(ip);
            Some(format!(
                "egress={}",
                if allowed { "allowed" } else { "blocked" }
            ))
        }
        None => Some("egress=unknown(未解析)".to_string()),
    }
}

/// 单行组合策略摘要：global / access_control / GeoIP / egress / SNAT / MSS 各自一个键值，便于扫读。
pub(crate) fn combined_policy_summary(config: &TomlConfig) -> String {
    let global = enabled_label(config.global.enabled);
    let ac = match &config.access_control.mode {
        AccessControlMode::Off => "off".to_string(),
        AccessControlMode::Whitelist => {
            format!("whitelist({})", config.access_control.entries.len())
        }
        AccessControlMode::Blacklist => {
            format!("blacklist({})", config.access_control.entries.len())
        }
    };
    let geoip =
        if config.geoip.enabled && (config.geoip.forward.enabled || config.geoip.ssh.enabled) {
            let mut parts = Vec::new();
            if config.geoip.forward.enabled {
                parts.push("forward");
            }
            if config.geoip.ssh.enabled {
                parts.push("ssh");
            }
            format!("on({})", parts.join("+"))
        } else {
            "off".to_string()
        };
    let egress = if config.egress_control.enabled {
        format!(
            "on({}cidr)",
            config.egress_control.allowed_target_cidrs.len()
        )
    } else {
        "off".to_string()
    };
    let snat = match config.snat.mode {
        SnatMode::Masquerade => "masquerade".to_string(),
        SnatMode::Off => "off".to_string(),
        SnatMode::Fixed => {
            if config.snat.fixed_source_ip.trim().is_empty() {
                "fixed(回退 masquerade)".to_string()
            } else {
                format!("fixed({})", config.snat.fixed_source_ip)
            }
        }
    };
    let mss = if config.mss_clamp.enabled {
        format!("on({})", config.mss_clamp.size)
    } else {
        "off".to_string()
    };
    format!(
        "组合策略：global={global}, access_control={ac}, GeoIP={geoip}, egress={egress}, SNAT={snat}, MSS={mss}"
    )
}

/// 单行 last-good 摘要：enabled / 缓存条数 / 最近成功时间。完整每条规则缓存通过 l 入口查看。
pub(crate) fn last_good_summary(config: &TomlConfig, state: &LastGoodState) -> String {
    let cached = state.rules.len();
    let last = match state.last_success_at {
        Some(ts) => format_cli_time_with(ts, &config.ui),
        None => "(无)".to_string(),
    };
    format!(
        "last-good：{}，缓存 {cached} 条，最近成功 {last}",
        if config.last_good.enabled {
            "enabled"
        } else {
            "disabled"
        }
    )
}

pub(super) fn show_nft_rules() -> Result<(), io::Error> {
    for (family, table) in [
        ("ip", "self-nat"),
        ("ip", "self-filter"),
        ("ip6", "self-nat"),
        ("ip6", "self-filter"),
    ] {
        println!("\n# table {family} {table}");
        let output = Command::new("/usr/sbin/nft")
            .arg("list")
            .arg("table")
            .arg(family)
            .arg(table)
            .output();
        match output {
            Ok(output) if output.status.success() => {
                print!("{}", String::from_utf8_lossy(&output.stdout));
            }
            Ok(output) => {
                println!("{}", String::from_utf8_lossy(&output.stderr));
            }
            Err(e) => {
                println!("读取 nft 表失败: {e}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
