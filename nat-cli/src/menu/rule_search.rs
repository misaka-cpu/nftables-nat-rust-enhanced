use nat_common::audit::AuditResult;
use nat_common::{NftCell, TomlConfig, forward_test, quota};
use serde_json::json;
use std::io;

use super::connectivity::test_forward_rule;
use super::rules::{
    PortConflictAction, RuleEditPatch, audit_port_conflict_override, build_edited_rule,
    changed_fields, confirm_port_conflict_override_interactive, delete_rule_at, edit_rule_at,
    editable_sport, format_rule, prompt_rule_edit_patch, render_rule_edit_summary,
    rule_edit_snapshot, rule_ingress, rule_status, toggle_rule_at, validate_rule_edit_conflicts,
};
use super::{
    MenuOutcome, audit_cli, confirm, is_cancel, load_toml_config, print_config_saved_hint, prompt,
    prompt_index, save_toml_config, wait_enter_to_return,
};

fn matching_rule_indices(rules: &[NftCell], keyword: &str) -> Vec<usize> {
    let keyword = keyword.to_lowercase();
    let port = keyword.parse::<u16>().ok();
    rules
        .iter()
        .enumerate()
        .filter_map(|(index, rule)| {
            let ports = editable_sport(rule)?;
            let fields = rule_edit_snapshot(rule);
            let matches = port.is_some_and(|p| (ports.start..=ports.end).contains(&p))
                || fields.sport == keyword
                || fields.dport == keyword
                || fields.target.to_lowercase().contains(&keyword)
                || rule.snat_ip().is_some_and(|ip| ip.contains(&keyword))
                || fields
                    .comment
                    .is_some_and(|text| text.to_lowercase().contains(&keyword));
            matches.then_some(index)
        })
        .collect()
}

pub(super) fn search_rules_interactive(path: &str) -> Result<(), io::Error> {
    let config = load_toml_config(path)?;
    let keyword = prompt("搜索转发规则（端口、域名、IP 或备注，0/q 或回车返回）: ")?;
    if keyword.is_empty() || is_cancel(&keyword) {
        return Ok(());
    }
    let matches = matching_rule_indices(&config.rules, &keyword);
    if matches.is_empty() {
        println!("没有匹配的转发规则。");
        return wait_enter_to_return();
    }
    println!("找到 {} 条转发规则，编号与编辑菜单一致：", matches.len());
    for &index in &matches {
        let rule = &config.rules[index];
        println!(
            "{}) [{}] {}",
            index + 1,
            rule_status(rule),
            format_rule(rule)
        );
    }
    let index = loop {
        let Some(index) = prompt_index("请选择搜索结果中的规则编号: ", config.rules.len())?
        else {
            return Ok(());
        };
        if matches.contains(&index) {
            break index;
        }
        println!("该编号不在搜索结果中，请重新输入。");
    };
    let number = index + 1;
    let rule = &config.rules[index];
    println!(
        "已选择 {number}) [{}] {}",
        rule_status(rule),
        format_rule(rule)
    );
    println!("1) 编辑  2) 复制  3) 启用/禁用  4) 测试连通性  5) 删除  0) 返回");
    let Some(action) = prompt_index("请选择操作: ", 5)? else {
        return Ok(());
    };
    let outcome = match action + 1 {
        1 => edit_rule_at(path, config, index)?,
        2 => copy_rule_at(path, config, index)?,
        3 => return toggle_rule_at(path, config, index),
        4 => {
            if let Some(testable) = forward_test::rule_to_testable_rule(index, rule) {
                return test_forward_rule(&config, &testable);
            }
            println!("该规则不支持连通性测试。");
            MenuOutcome::Done
        }
        5 => delete_rule_at(path, config, index)?,
        _ => unreachable!(),
    };
    if outcome == MenuOutcome::Cancelled {
        return Ok(());
    }
    wait_enter_to_return()
}

fn build_rule_copy(
    config: &TomlConfig,
    index: usize,
    patch: &RuleEditPatch,
) -> Result<NftCell, String> {
    let original = &config.rules[index];
    let copy = build_edited_rule(original, patch)?;
    if changed_fields(original, &copy).is_empty() {
        return Err("副本与原规则相同，未添加。".to_string());
    }
    // 副本将追加在末尾，冲突检查必须包含原规则。
    validate_rule_edit_conflicts(config, config.rules.len(), &copy)?;
    Ok(copy)
}

fn copy_rule_at(path: &str, mut config: TomlConfig, index: usize) -> io::Result<MenuOutcome> {
    println!("复制规则，回车保留原值。启用副本时，入口端口和协议不能与已启用的规则冲突。");
    let Some(patch) = prompt_rule_edit_patch(&config.rules[index])? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let copy = build_rule_copy(&config, index, &patch)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let Some(ingress) = rule_ingress(&copy) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "该规则不支持复制",
        ));
    };
    let ports = ingress.ports;
    let PortConflictAction::Proceed {
        override_conflicts,
        warning,
    } = confirm_port_conflict_override_interactive(ports.start, ports.end)?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    if let Some(warning) = warning {
        println!("warning: {warning}");
    }

    println!("将新增以下副本，原规则保持不变：");
    for line in render_rule_edit_summary(&copy) {
        println!("{line}");
    }
    if copy.quota_enabled() {
        println!(
            "沿用配额：{} / {}，不复制流量统计。",
            quota::format_bytes(copy.quota_bytes()),
            copy.quota_period()
        );
    }
    if !confirm("确认新增副本？[y/N] ")? {
        return Ok(MenuOutcome::Cancelled);
    }
    let new_index = config.rules.len();
    config.rules.push(copy);
    save_toml_config(path, &config, "rule.copy")?;
    audit_port_conflict_override(
        path,
        ports.start,
        ports.end,
        ingress.protocol,
        &override_conflicts,
    );
    audit_cli(
        path,
        "rule.copy",
        AuditResult::Ok,
        json!({"source_index": index, "index": new_index}),
    );
    println!("已复制为规则 {}。", new_index + 1);
    print_config_saved_hint(path, "rule.copy");
    Ok(MenuOutcome::Done)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::super::rules::PortRangeSpec;
    use super::*;

    fn config() -> TomlConfig {
        TomlConfig::from_toml_str(
            r#"
[[rules]]
type = "single"
ip_version = "ipv4"
sport = 30000
dport = 443
domain = "c6c60de4-e622-4ef8-aa6e-27052036c4f5.ip.example.xyz"
snat_ip = "192.0.2.10"
comment = "aly-sp"
quota_enabled = true
quota_bytes = 1024

[[rules]]
type = "range"
enabled = false
port_start = 31000
port_end = 31010
domain = "198.51.100.1"
comment = "备用节点"
"#,
        )
        .unwrap()
    }

    #[test]
    fn search_includes_disabled_ranges_and_keeps_original_indices() {
        let rules = config().rules;
        for query in [
            "31000",
            "31005",
            "31010",
            "31000-31010",
            "198.51.100",
            "备用",
        ] {
            assert_eq!(matching_rule_indices(&rules, query), [1]);
        }
        for query in ["30000", "443", "IP.EXAMPLE", "ALY-SP", "192.0.2.10"] {
            assert_eq!(matching_rule_indices(&rules, query), [0]);
        }
        assert!(matching_rule_indices(&rules, "31011").is_empty());
    }

    #[test]
    fn copy_preserves_unedited_fields_and_checks_conflicts_with_source() {
        let config = config();
        let mut patch = RuleEditPatch {
            sport: Some(PortRangeSpec::single(30001)),
            ..Default::default()
        };
        let copy = build_rule_copy(&config, 0, &patch).unwrap();
        assert_eq!(changed_fields(&config.rules[0], &copy), ["sport"]);
        assert_eq!(copy.snat_ip(), Some("192.0.2.10"));
        assert!(copy.quota_enabled());
        assert_eq!(copy.quota_bytes(), 1024);

        patch.sport = None;
        patch.target = Some("next.example.org".to_string());
        assert!(
            build_rule_copy(&config, 0, &patch)
                .unwrap_err()
                .contains("冲突")
        );
        patch.enabled = Some(false);
        let disabled = build_rule_copy(&config, 0, &patch).unwrap();
        assert!(!disabled.enabled());
        assert_eq!(rule_edit_snapshot(&disabled).target, "next.example.org");
        assert!(config.rules[0].enabled());
    }
}
