use log::warn;
use nat_common::audit::AuditResult;
use nat_common::{TomlConfig, quota, stats as traffic_stats};
use serde_json::json;
use std::io;

use super::rules::{
    PortConflict, PortConflictAction, PortConflictCheck, RuleIngress, audit_port_conflict_override,
    check_listening_port_conflicts, confirm_listener_override, editable_sport, format_rule,
    rule_ingress, rule_status, validate_rule_edit_conflicts,
};
use super::{
    audit_cli, confirm, is_cancel, load_toml_config, print_config_saved_hint, prompt, prompt_index,
    save_toml_config, wait_enter_to_return,
};
use std::collections::BTreeSet;

fn parse_selection(input: &str, count: usize) -> io::Result<BTreeSet<usize>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("请输入 1 到 {count} 之间的编号或升序范围，例如 1,3-5"),
        )
    };
    let mut selected = BTreeSet::new();
    for item in input.split([',', '，']) {
        let (start, end) = item.split_once('-').unwrap_or((item, item));
        let first = start.trim().parse::<usize>().map_err(|_| invalid())?;
        let last = end.trim().parse::<usize>().map_err(|_| invalid())?;
        if first == 0 || first > last || last > count {
            return Err(invalid());
        }
        selected.extend(first - 1..last);
    }
    Ok(selected)
}

pub(super) fn interactive(path: &str) -> io::Result<()> {
    let config = load_toml_config(path)?;
    let mut has_rules = false;
    for (i, rule) in config.rules.iter().enumerate() {
        if editable_sport(rule).is_some() {
            has_rules = true;
            println!("{}) [{}] {}", i + 1, rule_status(rule), format_rule(rule));
        }
    }
    if !has_rules {
        println!("当前没有可启停的转发规则。");
        return wait_enter_to_return();
    }
    let selected = loop {
        let input = prompt("规则编号（例如 1,3-5，0 返回，q 取消）: ")?;
        if input.is_empty() || is_cancel(&input) {
            return Ok(());
        }
        match parse_selection(&input, config.rules.len()) {
            Ok(indices)
                if indices
                    .iter()
                    .all(|&i| editable_sport(&config.rules[i]).is_some()) =>
            {
                break indices;
            }
            Ok(_) => println!("所选编号包含不可启停的规则，请重新输入。"),
            Err(e) => println!("{e}"),
        }
    };
    let Some(action) = prompt_index("1) 批量启用  2) 批量禁用: ", 2)? else {
        return Ok(());
    };
    let enabled = action == 0;
    toggle(path, config, selected, enabled, true)
}

// 只修改内存中的候选配置。全部设置后再检查，才能发现同批启用的规则相互冲突。
fn prepare(
    config: &mut TomlConfig,
    mut selected: BTreeSet<usize>,
    enabled: bool,
) -> io::Result<BTreeSet<usize>> {
    for &i in &selected {
        if config.rules.get(i).and_then(editable_sport).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("编号 {} 不是可启停的转发规则", i + 1),
            ));
        }
    }
    selected.retain(|&i| config.rules[i].enabled() != enabled);
    for &i in &selected {
        config.rules[i].set_enabled(enabled);
    }
    if enabled {
        for &i in &selected {
            config.rules[i].validate_target_ip_version().map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("规则 {}：{e}", i + 1))
            })?;
            validate_rule_edit_conflicts(config, i, &config.rules[i]).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("规则 {} 与其他规则冲突，未保存。\n{e}", i + 1),
                )
            })?;
        }
    }
    Ok(selected)
}

type PortOverrides = Vec<(RuleIngress, Vec<PortConflict>)>;

// 一批启用只读取一次 ss。任何一条取消都放弃整批，保存成功后再记录放行审计。
fn confirm_enable_ports(
    config: &TomlConfig,
    changed: &BTreeSet<usize>,
    check: PortConflictCheck,
    mut ask: impl FnMut(u16, u16, Vec<PortConflict>) -> io::Result<PortConflictAction>,
) -> io::Result<Option<PortOverrides>> {
    let mut overrides = Vec::new();
    let listeners = match check {
        PortConflictCheck::Clear => return Ok(Some(overrides)),
        PortConflictCheck::Unavailable(warning) => {
            println!("warning: {warning}");
            return Ok(Some(overrides));
        }
        PortConflictCheck::Conflicts(listeners) => listeners,
    };
    for ingress in changed
        .iter()
        .filter_map(|&i| rule_ingress(&config.rules[i]))
    {
        let ports = ingress.ports;
        let conflicts: Vec<_> = listeners
            .iter()
            .filter(|entry| (ports.start..=ports.end).contains(&entry.port))
            .cloned()
            .collect();
        if !conflicts.is_empty() {
            let PortConflictAction::Proceed {
                override_conflicts, ..
            } = ask(ports.start, ports.end, conflicts)?
            else {
                return Ok(None);
            };
            overrides.push((ingress, override_conflicts));
        }
    }
    Ok(Some(overrides))
}

pub(super) fn toggle(
    path: &str,
    mut config: TomlConfig,
    selected: BTreeSet<usize>,
    enabled: bool,
    batch: bool,
) -> io::Result<()> {
    let changed = prepare(&mut config, selected, enabled)?;
    let Some(&first) = changed.first() else {
        println!("所选规则已是目标状态，未修改配置。");
        return wait_enter_to_return();
    };
    let action = if enabled { "启用" } else { "禁用" };
    if batch {
        println!("将{action}以下 {} 条规则：", changed.len());
        for &i in &changed {
            println!("{}) {}", i + 1, format_rule(&config.rules[i]));
        }
        if !confirm("确认批量修改？[y/N] ")? {
            return Ok(());
        }
    }
    let mut overrides = Vec::new();
    if enabled {
        let Some(confirmed) = confirm_enable_ports(
            &config,
            &changed,
            check_listening_port_conflicts(1, u16::MAX),
            confirm_listener_override,
        )?
        else {
            return Ok(());
        };
        overrides = confirmed;
    }
    let reason = if batch {
        "rule.batch.toggle"
    } else {
        "rule.toggle"
    };
    save_toml_config(path, &config, reason)?;
    for (ingress, conflicts) in overrides {
        audit_port_conflict_override(
            path,
            ingress.ports.start,
            ingress.ports.end,
            ingress.protocol,
            &conflicts,
        );
    }
    if enabled && changed.iter().any(|&i| config.rules[i].quota_enabled()) {
        reset_quota_notifications(&config, &changed);
    }
    if batch {
        audit_cli(
            path,
            reason,
            AuditResult::Ok,
            json!({"indices":changed, "enabled": enabled}),
        );
        println!("已批量{action} {} 条规则。", changed.len());
    } else {
        audit_cli(
            path,
            if enabled {
                "rule.enable"
            } else {
                "rule.disable"
            },
            AuditResult::Ok,
            json!({"index":first}),
        );
        println!("规则已{action}。");
    }
    print_config_saved_hint(path, reason);
    wait_enter_to_return()
}

fn reset_quota_notifications(config: &TomlConfig, changed: &BTreeSet<usize>) {
    let stats = traffic_stats::load_state(&config.stats.data_file);
    let mut state = quota::QuotaState::load(&config.quota.state_file);
    for usage in quota::compute_usages(&config.rules, &stats, chrono::Utc::now()) {
        if !changed.contains(&usage.original_index) {
            continue;
        }
        if usage.exceeded() {
            println!(
                "规则 {} 当前周期已用流量仍超过配额（{} >= {}），重新启用后可能再次自动禁用。",
                usage.original_index + 1,
                quota::format_bytes(usage.used_bytes),
                quota::format_bytes(usage.limit_bytes)
            );
        }
        state.clear_for_rule(&usage.notify_id);
    }
    if let Err(e) = state.save(&config.quota.state_file) {
        warn!(
            "重置 quota 通知去重状态失败 ({}): {e}",
            config.quota.state_file
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_selection_is_bounded_deduplicated_and_one_based() -> io::Result<()> {
        assert_eq!(
            parse_selection(" 4， 2-4,1, 3 ", 4)?,
            BTreeSet::from([0, 1, 2, 3])
        );
        for input in [
            "",
            "0",
            "1,0",
            "1,,2",
            "3-1",
            "1-5",
            "1-18446744073709551615",
            "-1",
            "1-2-3",
        ] {
            assert!(parse_selection(input, 4).is_err(), "{input}");
        }
        Ok(())
    }

    fn sample() -> io::Result<TomlConfig> {
        TomlConfig::from_toml_str(
            r#"
[[rules]]
type="single"
sport=8000
dport=443
domain="first.example.com"
enabled=false
[[rules]]
type="range"
port_start=7999
port_end=8001
domain="second.example.com"
enabled=false
[[rules]]
type="single"
sport=8100
dport=80
domain="third.example.com"
enabled=true
[[rules]]
type="drop"
src_port=53
"#,
        )
        .map_err(io::Error::other)
    }

    #[test]
    fn batch_enable_rejects_internal_and_existing_conflicts() -> io::Result<()> {
        let mut cfg = sample()?;
        assert!(prepare(&mut cfg, BTreeSet::from([0, 1]), true).is_err());
        let mut cfg = sample()?;
        cfg.rules[1].set_enabled(true);
        assert!(prepare(&mut cfg, BTreeSet::from([0]), true).is_err());
        Ok(())
    }

    #[test]
    fn enable_rejects_legacy_target_family_mismatch() -> io::Result<()> {
        let mut cfg = sample()?;
        if let nat_common::NftCell::Single {
            domain, ip_version, ..
        } = &mut cfg.rules[0]
        {
            *domain = "2001:db8::2".into();
            *ip_version = nat_common::IpVersion::V4;
        }
        assert!(prepare(&mut cfg, BTreeSet::from([0]), true).is_err());
        Ok(())
    }

    #[test]
    fn enable_checks_only_changed_ports_and_cancel_discards_all_overrides() -> io::Result<()> {
        use super::super::rules::{parse_ss_listening_conflicts, port_conflict_action_from_answer};
        let mut cfg = sample()?;
        cfg.rules[2].set_enabled(false);
        let changed = prepare(&mut cfg, BTreeSet::from([1, 2]), true)?;
        let ss = "tcp LISTEN 0 128 0.0.0.0:8001 *:*\ntcp LISTEN 0 128 0.0.0.0:8100 *:*";
        let listeners =
            || PortConflictCheck::Conflicts(parse_ss_listening_conflicts(ss, 1, u16::MAX));
        let mut seen = Vec::new();
        let result = confirm_enable_ports(&cfg, &changed, listeners(), |start, end, hits| {
            seen.push((start, end, hits[0].port));
            let choice = if start == 8100 { "" } else { "y" };
            Ok(port_conflict_action_from_answer(hits, choice))
        })?;
        assert_eq!(seen, [(7999, 8001, 8001), (8100, 8100, 8100)]);
        assert!(result.is_none());
        let approved =
            confirm_enable_ports(&cfg, &BTreeSet::from([2]), listeners(), |_, _, hits| {
                Ok(port_conflict_action_from_answer(hits, "y"))
            })?
            .unwrap_or_default();
        assert_eq!(approved.len(), 1);
        assert_eq!(approved[0].1[0].port, 8100);
        Ok(())
    }

    #[test]
    fn batch_skips_unchanged_rules_and_rejects_drop() -> io::Result<()> {
        let mut cfg = sample()?;
        assert!(prepare(&mut cfg, BTreeSet::from([2, 3]), false).is_err());
        assert!(cfg.rules[2].enabled());
        assert_eq!(
            prepare(&mut cfg, BTreeSet::from([0, 2]), true)?,
            BTreeSet::from([0])
        );
        assert!(!cfg.rules[1].enabled());
        assert!(prepare(&mut cfg, BTreeSet::from([0, 2]), true)?.is_empty());
        assert_eq!(
            prepare(&mut cfg, BTreeSet::from([0, 2]), false)?,
            BTreeSet::from([0, 2])
        );
        assert!(!cfg.rules[0].enabled() && !cfg.rules[2].enabled());
        Ok(())
    }
}
