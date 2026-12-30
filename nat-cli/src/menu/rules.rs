//! 添加、编辑、删除和启停转发规则，以及端口冲突检查。

use log::warn;
use nat_common::audit::AuditResult;
use nat_common::last_good::{self, LastGoodPruneResult, LastGoodState};
use nat_common::{IpVersion, NftCell, Protocol, TomlConfig};
use serde_json::json;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::process::Command;

use super::{
    MenuOutcome, audit_cli, batch, confirm, is_cancel, load_toml_config, print_config_saved_hint,
    prompt, prompt_field, prompt_index, save_toml_config, wait_enter_to_return,
};

fn read_new_rule_line(
    label: &str,
    read: impl FnOnce(&str) -> io::Result<String>,
) -> io::Result<Option<String>> {
    let value = read(label)?;
    Ok((!is_cancel(&value)).then_some(value))
}

pub(super) fn add_single_interactive(path: &str) -> io::Result<MenuOutcome> {
    let Some(sport) = prompt_field("监听端口 sport: ", parse_port)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(domain) = prompt_field("目标地址 domain: ", validate_target_address)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(dport) = prompt_field("目标端口 dport: ", parse_port)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(protocol) = prompt_field("协议 tcp/udp/all [tcp]: ", parse_protocol)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(ip_version) = prompt_target_ip_version(&domain)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(extras) = prompt_new_rule_extras(ip_version, prompt)? else {
        return Ok(MenuOutcome::Cancelled);
    };

    let conflict_override = match confirm_port_conflict_override_interactive(sport, sport)? {
        PortConflictAction::Proceed {
            override_conflicts,
            warning,
        } => {
            if let Some(warning) = warning {
                println!("warning: {warning}");
            }
            override_conflicts
        }
        PortConflictAction::Cancel => return Ok(MenuOutcome::Cancelled),
    };

    let mut config = load_toml_config(path)?;
    add_single_rule(
        &mut config,
        sport,
        dport,
        domain,
        protocol,
        ip_version,
        extras,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    save_toml_config(path, &config, "rule.add.single")?;
    audit_port_conflict_override(path, sport, sport, protocol, &conflict_override);
    audit_cli(
        path,
        "rule.add",
        AuditResult::Ok,
        json!({
            "type": "single",
            "sport": sport,
            "dport": dport,
            "protocol": protocol.to_string(),
            "ip_version": ip_version.to_string(),
        }),
    );
    println!("已添加规则。");
    print_config_saved_hint(path, "rule.add.single");
    Ok(MenuOutcome::Done)
}

pub(super) fn add_range_interactive(path: &str) -> io::Result<MenuOutcome> {
    let Some(port_start) = prompt_field("监听起始端口 port_start: ", |value| {
        let start = parse_port(value)?;
        if start == u16::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "起始端口必须小于 65535",
            ));
        }
        Ok(start)
    })?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(port_end) = prompt_field("监听结束端口 port_end: ", |value| {
        let end = parse_port(value)?;
        if end <= port_start {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("结束端口必须大于 {port_start}"),
            ));
        }
        Ok(end)
    })?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(domain) = prompt_field("目标地址 domain: ", validate_target_address)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(protocol) = prompt_field("协议 tcp/udp/all [tcp]: ", parse_protocol)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(ip_version) = prompt_target_ip_version(&domain)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    let Some(extras) = prompt_new_rule_extras(ip_version, prompt)? else {
        return Ok(MenuOutcome::Cancelled);
    };

    let conflict_override = match confirm_port_conflict_override_interactive(port_start, port_end)?
    {
        PortConflictAction::Proceed {
            override_conflicts,
            warning,
        } => {
            if let Some(warning) = warning {
                println!("warning: {warning}");
            }
            override_conflicts
        }
        PortConflictAction::Cancel => return Ok(MenuOutcome::Cancelled),
    };

    let mut config = load_toml_config(path)?;
    add_range_rule(
        &mut config,
        port_start,
        port_end,
        domain,
        protocol,
        ip_version,
        extras,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    save_toml_config(path, &config, "rule.add.range")?;
    audit_port_conflict_override(path, port_start, port_end, protocol, &conflict_override);
    audit_cli(
        path,
        "rule.add",
        AuditResult::Ok,
        json!({
            "type": "range",
            "port_start": port_start,
            "port_end": port_end,
            "protocol": protocol.to_string(),
            "ip_version": ip_version.to_string(),
        }),
    );
    println!("已添加端口段规则。当前模型会转发到目标同端口段。");
    print_config_saved_hint(path, "rule.add.range");
    Ok(MenuOutcome::Done)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortConflict {
    pub protocol: String,
    pub state: String,
    pub local_addr: String,
    pub port: u16,
    pub process: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortConflictCheck {
    Clear,
    Conflicts(Vec<PortConflict>),
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortConflictAction {
    Proceed {
        override_conflicts: Vec<PortConflict>,
        warning: Option<String>,
    },
    Cancel,
}

#[derive(Debug, Clone)]
pub(crate) struct PortConflictCommandOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub(super) fn confirm_port_conflict_override_interactive(
    port_start: u16,
    port_end: u16,
) -> Result<PortConflictAction, io::Error> {
    match check_listening_port_conflicts(port_start, port_end) {
        PortConflictCheck::Clear => Ok(PortConflictAction::Proceed {
            override_conflicts: Vec::new(),
            warning: None,
        }),
        PortConflictCheck::Unavailable(warning) => Ok(PortConflictAction::Proceed {
            override_conflicts: Vec::new(),
            warning: Some(warning),
        }),
        PortConflictCheck::Conflicts(conflicts) => {
            confirm_listener_override(port_start, port_end, conflicts)
        }
    }
}

pub(super) fn confirm_listener_override(
    port_start: u16,
    port_end: u16,
    conflicts: Vec<PortConflict>,
) -> io::Result<PortConflictAction> {
    for line in port_conflict_warning_lines(port_start, port_end, &conflicts) {
        println!("{line}");
    }
    let answer = prompt("是否仍继续？[y/N] ")?;
    Ok(port_conflict_action_from_answer(conflicts, &answer))
}

pub(crate) fn check_listening_port_conflicts(port_start: u16, port_end: u16) -> PortConflictCheck {
    check_listening_port_conflicts_with(port_start, port_end, || {
        Command::new("ss")
            .arg("-lntup")
            .output()
            .map(|output| PortConflictCommandOutput {
                success: output.status.success(),
                stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            })
    })
}

pub(crate) fn check_listening_port_conflicts_with<F>(
    port_start: u16,
    port_end: u16,
    run_ss: F,
) -> PortConflictCheck
where
    F: FnOnce() -> Result<PortConflictCommandOutput, io::Error>,
{
    match run_ss() {
        Ok(output) if output.success => {
            let conflicts = parse_ss_listening_conflicts(&output.stdout, port_start, port_end);
            if conflicts.is_empty() {
                PortConflictCheck::Clear
            } else {
                PortConflictCheck::Conflicts(conflicts)
            }
        }
        Ok(output) => {
            let stderr = output.stderr.trim();
            let reason = if stderr.is_empty() {
                "入口端口占用检测失败：ss 返回非零状态；将继续操作。".to_string()
            } else {
                format!("入口端口占用检测失败：{stderr}；将继续操作。")
            };
            PortConflictCheck::Unavailable(reason)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => PortConflictCheck::Unavailable(
            "无法检测入口端口占用：未找到 ss 命令；将继续操作，不会自动安装 iproute2。".to_string(),
        ),
        Err(e) => {
            PortConflictCheck::Unavailable(format!("入口端口占用检测失败：{e}；将继续操作。"))
        }
    }
}

pub(crate) fn parse_ss_listening_conflicts(
    ss_output: &str,
    port_start: u16,
    port_end: u16,
) -> Vec<PortConflict> {
    let mut conflicts: Vec<PortConflict> = ss_output
        .lines()
        .filter_map(parse_ss_listening_line)
        .filter(|entry| entry.port >= port_start && entry.port <= port_end)
        .collect();
    conflicts.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.local_addr.cmp(&b.local_addr))
    });
    conflicts
}

fn parse_ss_listening_line(line: &str) -> Option<PortConflict> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 5 {
        return None;
    }
    let protocol = fields[0];
    if !(protocol.starts_with("tcp") || protocol.starts_with("udp")) {
        return None;
    }
    let local_addr = fields[4];
    let port = parse_port_from_ss_local_addr(local_addr)?;
    let process_raw = if fields.len() > 6 {
        fields[6..].join(" ")
    } else {
        String::new()
    };
    Some(PortConflict {
        protocol: protocol.to_string(),
        state: fields[1].to_string(),
        local_addr: local_addr.to_string(),
        port,
        process: extract_ss_process_name(&process_raw).unwrap_or_else(|| "-".to_string()),
    })
}

fn parse_port_from_ss_local_addr(local_addr: &str) -> Option<u16> {
    let (_, port) = local_addr.rsplit_once(':')?;
    if port == "*" {
        return None;
    }
    port.parse::<u16>().ok()
}

fn extract_ss_process_name(raw: &str) -> Option<String> {
    let start = raw.find('"')?;
    let rest = &raw[start + 1..];
    let end = rest.find('"')?;
    let name = &rest[..end];
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

pub(crate) fn port_conflict_warning_lines(
    port_start: u16,
    port_end: u16,
    conflicts: &[PortConflict],
) -> Vec<String> {
    let mut lines = Vec::new();
    if port_start == port_end {
        lines.push(format!("检测到入口端口 {port_start} 已被本机服务监听："));
    } else {
        lines.push(format!(
            "检测到入口端口段 {port_start}-{port_end} 内已有本机服务监听："
        ));
    }
    for conflict in conflicts.iter().take(10) {
        lines.push(format!(
            "{} {} {} process={}",
            conflict.protocol, conflict.state, conflict.local_addr, conflict.process
        ));
    }
    if conflicts.len() > 10 {
        lines.push(format!(
            "... 还有 {} 个监听项未显示。",
            conflicts.len() - 10
        ));
    }
    lines.push("继续操作可能导致转发不可用。".to_string());
    lines
}

pub(crate) fn port_conflict_action_from_answer(
    conflicts: Vec<PortConflict>,
    answer: &str,
) -> PortConflictAction {
    if matches!(answer.trim(), "y" | "Y") {
        PortConflictAction::Proceed {
            override_conflicts: conflicts,
            warning: None,
        }
    } else {
        PortConflictAction::Cancel
    }
}

pub(super) fn audit_port_conflict_override(
    path: &str,
    port_start: u16,
    port_end: u16,
    protocol: Protocol,
    conflicts: &[PortConflict],
) {
    if conflicts.is_empty() {
        return;
    }
    let preview: Vec<serde_json::Value> = conflicts
        .iter()
        .take(10)
        .map(|conflict| {
            json!({
                "protocol": conflict.protocol,
                "state": conflict.state,
                "local_addr": conflict.local_addr,
                "port": conflict.port,
                "process": conflict.process,
            })
        })
        .collect();
    audit_cli(
        path,
        "port_conflict.override",
        AuditResult::Warn,
        json!({
            "port_start": port_start,
            "port_end": port_end,
            "protocol": protocol.to_string(),
            "conflict_count": conflicts.len(),
            "conflicts_preview": preview,
        }),
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PortRangeSpec {
    pub start: u16,
    pub end: u16,
}

impl PortRangeSpec {
    pub(crate) fn new(start: u16, end: u16) -> Result<Self, String> {
        if start == 0 || end == 0 {
            return Err("端口必须是 1-65535".to_string());
        }
        if start > end {
            return Err(format!("起始端口 {start} 不能大于结束端口 {end}"));
        }
        Ok(Self { start, end })
    }

    pub(super) fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    fn is_single(self) -> bool {
        self.start == self.end
    }

    fn overlaps(self, other: Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }
}

impl fmt::Display for PortRangeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_single() {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RuleEditPatch {
    pub sport: Option<PortRangeSpec>,
    pub target: Option<String>,
    pub dport: Option<u16>,
    pub protocol: Option<Protocol>,
    pub enabled: Option<bool>,
    pub snat_ip: Option<Option<String>>,
    pub comment: Option<Option<String>>,
}

impl RuleEditPatch {
    fn is_empty(&self) -> bool {
        self.sport.is_none()
            && self.target.is_none()
            && self.dport.is_none()
            && self.protocol.is_none()
            && self.enabled.is_none()
            && self.snat_ip.is_none()
            && self.comment.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleEditSnapshot {
    pub rule_type: String,
    pub sport: String,
    pub target: String,
    pub dport: String,
    pub protocol: String,
    pub ip_version: String,
    pub snat_ip: String,
    pub enabled: bool,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RuleIngress {
    pub(super) ports: PortRangeSpec,
    pub(super) protocol: Protocol,
    ip_version: IpVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleEditConflict {
    pub other_index: usize,
    pub edited_ports: PortRangeSpec,
    pub other_ports: PortRangeSpec,
    pub edited_protocol: Protocol,
    pub other_protocol: Protocol,
    pub edited_ip_version: IpVersion,
    pub other_ip_version: IpVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleEditConfirmation {
    Save,
    Cancel,
}

pub(super) fn edit_rule_interactive(path: &str) -> io::Result<MenuOutcome> {
    let config = load_toml_config(path)?;
    if config.rules.is_empty() {
        println!("当前没有可编辑规则。");
        return Ok(MenuOutcome::Done);
    }

    println!("当前规则：");
    for (index, rule) in config.rules.iter().enumerate() {
        println!(
            "{}) [{}] {}",
            index + 1,
            rule_status(rule),
            format_rule(rule)
        );
    }
    println!("0) 返回");

    let Some(index) = prompt_index("请选择要编辑的规则编号: ", config.rules.len())?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    edit_rule_at(path, config, index)
}

pub(super) fn edit_rule_at(
    path: &str,
    mut config: TomlConfig,
    rule_index: usize,
) -> io::Result<MenuOutcome> {
    let Some(original) = config.rules.get(rule_index).cloned() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "规则编号超出范围",
        ));
    };
    if matches!(original, NftCell::Drop { .. }) {
        println!("Drop 规则当前不支持在编辑器中修改，请通过对应专用菜单或重新添加规则处理。");
        return Ok(MenuOutcome::Done);
    }

    println!("当前规则完整摘要：");
    for line in render_rule_edit_summary(&original) {
        println!("{line}");
    }
    for line in render_rule_edit_unsupported_lines(&original) {
        println!("{line}");
    }

    let Some(patch) = prompt_rule_edit_patch(&original)? else {
        return Ok(MenuOutcome::Cancelled);
    };
    if patch.is_empty() {
        println!("未检测到修改，未保存配置。");
        return Ok(MenuOutcome::Done);
    }

    let edited = build_edited_rule(&original, &patch)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let changed = changed_fields(&original, &edited);
    if changed.is_empty() {
        println!("未检测到修改，未保存配置。");
        return Ok(MenuOutcome::Done);
    }

    validate_rule_edit_conflicts(&config, rule_index, &edited)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let conflict_override = if rule_edit_requires_port_conflict_check(&original, &edited) {
        if let Some(ingress) = rule_ingress(&edited) {
            match confirm_port_conflict_override_interactive(
                ingress.ports.start,
                ingress.ports.end,
            )? {
                PortConflictAction::Proceed {
                    override_conflicts,
                    warning,
                } => {
                    if let Some(warning) = warning {
                        println!("warning: {warning}");
                    }
                    override_conflicts
                }
                PortConflictAction::Cancel => {
                    return Ok(MenuOutcome::Cancelled);
                }
            }
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    println!("修改前 / 修改后摘要：");
    for line in render_rule_edit_diff_summary(&original, &edited) {
        println!("{line}");
    }
    let Some(confirm) = prompt_rule_edit_line("确认保存本次修改？[y/N] ")? else {
        return Ok(MenuOutcome::Cancelled);
    };
    if rule_edit_confirmation_from_answer(&confirm) != RuleEditConfirmation::Save {
        return Ok(MenuOutcome::Cancelled);
    }

    apply_rule_edit_to_config(&mut config, rule_index, edited.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    if let Err(e) = save_toml_config(path, &config, "rule.edit") {
        println!("保存失败，旧配置未覆盖: {e}");
        return Err(e);
    }
    if let Some(ingress) = rule_ingress(&edited) {
        audit_rule_edit_port_conflict_override(
            path,
            rule_index,
            ingress.ports.start,
            ingress.ports.end,
            ingress.protocol,
            &conflict_override,
        );
    }
    audit_cli(
        path,
        "rule.edit",
        AuditResult::Ok,
        rule_edit_audit_detail(rule_index, &original, &edited),
    );
    prune_last_good_cache_after_rule_edit(path, &config);

    println!("已编辑规则。");
    print_config_saved_hint(path, "rule.edit");
    for line in rule_edit_post_save_messages(&config, rule_index) {
        println!("{line}");
    }
    Ok(MenuOutcome::Done)
}

pub(super) fn prompt_rule_edit_patch(rule: &NftCell) -> Result<Option<RuleEditPatch>, io::Error> {
    println!("任意一步输入 0 返回或 q 取消，未保存的修改将放弃。");
    let mut patch = RuleEditPatch::default();

    if let Some(current) = editable_sport(rule) {
        let question = if current.is_single() {
            format!("当前入口端口：{current}\n是否修改？[y/N] ")
        } else {
            format!("当前入口端口段：{current}\n是否修改？[y/N] ")
        };
        match prompt_rule_edit_yes_no(&question)? {
            Some(true) => {
                let Some(next) = prompt_new_sport(rule)? else {
                    return Ok(None);
                };
                patch.sport = Some(next);
            }
            Some(false) => {}
            None => return Ok(None),
        }
    }

    let snapshot = rule_edit_snapshot(rule);
    println!("当前目标地址：{}", snapshot.target);
    match rule {
        NftCell::Single { ip_version, .. } | NftCell::Range { ip_version, .. } => {
            match prompt_rule_edit_yes_no("是否修改？[y/N] ")? {
                Some(true) => {
                    let Some(target) = prompt_new_target(*ip_version)? else {
                        return Ok(None);
                    };
                    patch.target = Some(target);
                }
                Some(false) => {}
                None => return Ok(None),
            }
        }
        NftCell::Redirect { .. } => {
            println!(
                "该字段当前不支持在编辑器中修改：redirect 规则目标固定为 localhost，请通过对应专用菜单或重新添加规则处理。"
            );
        }
        NftCell::Drop { .. } => {}
    }

    println!("当前目标端口：{}", snapshot.dport);
    match rule {
        NftCell::Single { .. } | NftCell::Redirect { .. } => {
            match prompt_rule_edit_yes_no("是否修改？[y/N] ")? {
                Some(true) => {
                    let Some(dport) = prompt_new_port("新的目标端口 dport: ")? else {
                        return Ok(None);
                    };
                    patch.dport = Some(dport);
                }
                Some(false) => {}
                None => return Ok(None),
            }
        }
        NftCell::Range { .. } => {
            println!(
                "该字段当前不支持在编辑器中单独修改：端口段规则的目标端口段随入口端口段保持一致，请通过入口端口段修改或重新添加规则处理。"
            );
        }
        NftCell::Drop { .. } => {}
    }

    println!("当前协议：{}", snapshot.protocol);
    match prompt_rule_edit_yes_no("是否修改？[y/N] ")? {
        Some(true) => {
            let Some(protocol) = prompt_new_protocol()? else {
                return Ok(None);
            };
            patch.protocol = Some(protocol);
        }
        Some(false) => {}
        None => return Ok(None),
    }

    println!(
        "当前启用状态：{}",
        if snapshot.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    match prompt_rule_edit_yes_no("是否切换？[y/N] ")? {
        Some(true) => patch.enabled = Some(!snapshot.enabled),
        Some(false) => {}
        None => return Ok(None),
    }

    println!("当前 SNAT IP：{}", snapshot.snat_ip);
    match rule {
        NftCell::Single { .. } | NftCell::Range { .. } => {
            print_snat_ip_hint();
            match prompt_rule_edit_yes_no("是否修改？[y/N] ")? {
                Some(true) => {
                    let Some(snat_ip) = prompt_field(
                        "新的 SNAT 出口 IP snat_ip（留空清空/默认）: ",
                        |value| {
                            let ip = parse_optional_snat_ip(value)?;
                            if ip.is_some()
                                && rule_ingress(rule)
                                    .is_some_and(|ingress| ingress.ip_version != IpVersion::V4)
                            {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "仅 IPv4 规则支持固定出口",
                                ));
                            }
                            Ok(ip)
                        },
                    )?
                    else {
                        return Ok(None);
                    };
                    patch.snat_ip = Some(snat_ip);
                }
                Some(false) => {}
                None => return Ok(None),
            }
        }
        NftCell::Redirect { .. } => {
            println!("redirect 本机重定向规则不生成转发 SNAT，snat_ip 不适用。");
        }
        NftCell::Drop { .. } => {}
    }

    println!(
        "当前备注：{}",
        snapshot.comment.as_deref().unwrap_or("(无)")
    );
    match prompt_rule_edit_yes_no("是否修改？[y/N] ")? {
        Some(true) => {
            let Some(comment) = prompt_rule_edit_line("新的备注 comment（留空表示清空）: ")?
            else {
                return Ok(None);
            };
            patch.comment = Some(parse_optional_comment(&comment));
        }
        Some(false) => {}
        None => return Ok(None),
    }

    Ok(Some(patch))
}

fn prompt_new_sport(rule: &NftCell) -> Result<Option<PortRangeSpec>, io::Error> {
    loop {
        let label = match rule {
            NftCell::Single { .. } => "新的入口端口 sport: ",
            NftCell::Range { .. } => "新的入口端口段 start-end: ",
            NftCell::Redirect {
                src_port_end: Some(_),
                ..
            } => "新的入口端口段 start-end: ",
            NftCell::Redirect { .. } => "新的入口端口 sport: ",
            NftCell::Drop { .. } => "新的入口端口: ",
        };
        let Some(raw) = prompt_rule_edit_line(label)? else {
            return Ok(None);
        };
        let parsed = match parse_port_range_spec(&raw) {
            Ok(range) => range,
            Err(e) => {
                println!("输入无效：{e}");
                continue;
            }
        };
        match rule {
            NftCell::Single { .. }
            | NftCell::Redirect {
                src_port_end: None, ..
            } => {
                if !parsed.is_single() {
                    println!("输入无效：该规则是单端口规则，请输入单个端口。");
                    continue;
                }
            }
            NftCell::Range { .. }
            | NftCell::Redirect {
                src_port_end: Some(_),
                ..
            } => {
                if parsed.is_single() {
                    println!("输入无效：该规则是端口段规则，请输入 start-end。");
                    continue;
                }
            }
            NftCell::Drop { .. } => {}
        }
        return Ok(Some(parsed));
    }
}

fn prompt_new_target(version: IpVersion) -> io::Result<Option<String>> {
    prompt_field("新的目标地址 target IP/domain: ", |raw| {
        let target = validate_target_address(raw)?;
        version
            .validate_target(&target)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(target)
    })
}

fn prompt_target_ip_version(target: &str) -> io::Result<Option<IpVersion>> {
    prompt_field("IP 版本 ipv4/ipv6/all [ipv4]: ", |raw| {
        let version = parse_ip_version(raw)?;
        version
            .validate_target(target)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(version)
    })
}

fn prompt_new_port(label: &str) -> Result<Option<u16>, io::Error> {
    loop {
        let Some(raw) = prompt_rule_edit_line(label)? else {
            return Ok(None);
        };
        match parse_port(&raw) {
            Ok(port) => return Ok(Some(port)),
            Err(e) => println!("输入无效：{e}"),
        }
    }
}

fn prompt_new_protocol() -> Result<Option<Protocol>, io::Error> {
    loop {
        let Some(raw) = prompt_rule_edit_line("新的协议 tcp/udp/all: ")? else {
            return Ok(None);
        };
        match parse_protocol(&raw) {
            Ok(protocol) => return Ok(Some(protocol)),
            Err(e) => println!("输入无效：{e}"),
        }
    }
}

fn prompt_rule_edit_yes_no(label: &str) -> Result<Option<bool>, io::Error> {
    loop {
        let Some(raw) = prompt_rule_edit_line(label)? else {
            return Ok(None);
        };
        match raw.trim() {
            "" | "n" | "N" => return Ok(Some(false)),
            "y" | "Y" => return Ok(Some(true)),
            _ => println!("请输入 y 或 n；输入 q / 0 可取消编辑。"),
        }
    }
}

fn prompt_rule_edit_line(label: &str) -> Result<Option<String>, io::Error> {
    prompt_result_to_rule_edit_input(prompt(label))
}

pub(crate) fn prompt_result_to_rule_edit_input(
    result: Result<String, io::Error>,
) -> Result<Option<String>, io::Error> {
    match result {
        Ok(value) => Ok((!is_cancel(&value)).then_some(value)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn parse_port_range_spec(value: &str) -> Result<PortRangeSpec, io::Error> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "端口不能为空"));
    }
    if let Some((start, end)) = trimmed.split_once('-') {
        let start = parse_port(start)?;
        let end = parse_port(end)?;
        PortRangeSpec::new(start, end).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    } else {
        Ok(PortRangeSpec::single(parse_port(trimmed)?))
    }
}

pub(crate) fn validate_target_address(value: &str) -> Result<String, io::Error> {
    let target = value.trim();
    if target.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "目标地址不能为空",
        ));
    }
    if target.parse::<IpAddr>().is_ok() || target.eq_ignore_ascii_case("localhost") {
        return Ok(target.to_string());
    }
    if target.len() > 253
        || target.contains(char::is_whitespace)
        || target.contains('/')
        || target.contains(':')
        || target.contains('*')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("目标地址不是合法 IP 或域名: {target}"),
        ));
    }
    let without_trailing_dot = target.trim_end_matches('.');
    if without_trailing_dot.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "目标地址不是合法域名",
        ));
    }
    for label in without_trailing_dot.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("目标域名 label 非法: {target}"),
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("目标域名 label 不能以短横线开头或结尾: {label}"),
            ));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("目标域名包含非法字符: {target}"),
            ));
        }
    }
    Ok(target.to_string())
}

pub(crate) fn build_edited_rule(
    original: &NftCell,
    patch: &RuleEditPatch,
) -> Result<NftCell, String> {
    let mut edited = original.clone();
    match &mut edited {
        NftCell::Single {
            enabled,
            sport,
            dport,
            domain,
            protocol,
            snat_ip,
            comment,
            ..
        } => {
            if let Some(next) = patch.enabled {
                *enabled = next;
            }
            if let Some(next) = patch.sport {
                if !next.is_single() {
                    return Err("单端口规则不能直接改为端口段；请重新添加端口段规则".to_string());
                }
                *sport = next.start;
            }
            if let Some(next) = &patch.target {
                *domain = validate_target_address(next).map_err(|e| e.to_string())?;
            }
            if let Some(next) = patch.dport {
                *dport = next;
            }
            if let Some(next) = patch.protocol {
                *protocol = next;
            }
            if let Some(next) = &patch.snat_ip {
                *snat_ip = next.clone();
            }
            if let Some(next) = &patch.comment {
                *comment = next.clone();
            }
        }
        NftCell::Range {
            enabled,
            port_start,
            port_end,
            domain,
            protocol,
            snat_ip,
            comment,
            ..
        } => {
            if let Some(next) = patch.enabled {
                *enabled = next;
            }
            if let Some(next) = patch.sport {
                if next.is_single() {
                    return Err("端口段规则不能直接改为单端口；请重新添加单端口规则".to_string());
                }
                *port_start = next.start;
                *port_end = next.end;
            }
            if let Some(next) = &patch.target {
                *domain = validate_target_address(next).map_err(|e| e.to_string())?;
            }
            if patch.dport.is_some() {
                return Err(
                    "端口段规则的目标端口段随入口端口段保持一致，当前不支持单独修改 dport"
                        .to_string(),
                );
            }
            if let Some(next) = patch.protocol {
                *protocol = next;
            }
            if let Some(next) = &patch.snat_ip {
                *snat_ip = next.clone();
            }
            if let Some(next) = &patch.comment {
                *comment = next.clone();
            }
        }
        NftCell::Redirect {
            enabled,
            src_port,
            src_port_end,
            dst_port,
            protocol,
            comment,
            ..
        } => {
            if let Some(next) = patch.enabled {
                *enabled = next;
            }
            if let Some(next) = patch.sport {
                match src_port_end {
                    Some(end) => {
                        if next.is_single() {
                            return Err(
                                "redirect 端口段规则不能直接改为单端口；请重新添加规则".to_string()
                            );
                        }
                        *src_port = next.start;
                        *end = next.end;
                    }
                    None => {
                        if !next.is_single() {
                            return Err(
                                "redirect 单端口规则不能直接改为端口段；请重新添加规则".to_string()
                            );
                        }
                        *src_port = next.start;
                    }
                }
            }
            if patch.target.is_some() {
                return Err("redirect 规则目标固定为 localhost，当前不支持修改目标地址".to_string());
            }
            if let Some(next) = patch.dport {
                *dst_port = next;
            }
            if let Some(next) = patch.protocol {
                *protocol = next;
            }
            if let Some(next) = &patch.comment {
                *comment = next.clone();
            }
        }
        NftCell::Drop { .. } => {
            return Err("Drop 规则当前不支持在编辑器中修改".to_string());
        }
    }
    edited.validate()?;
    edited.validate_target_ip_version()?;
    Ok(edited)
}

pub(crate) fn apply_rule_edit_to_config(
    config: &mut TomlConfig,
    index: usize,
    edited: NftCell,
) -> Result<Vec<String>, String> {
    if index >= config.rules.len() {
        return Err("规则编号超出范围".to_string());
    }
    edited.validate()?;
    validate_rule_edit_conflicts(config, index, &edited)?;
    let changed = changed_fields(&config.rules[index], &edited);
    if !changed.is_empty() {
        config.rules[index] = edited;
    }
    Ok(changed)
}

pub(crate) fn changed_fields(old: &NftCell, new: &NftCell) -> Vec<String> {
    let old = rule_edit_snapshot(old);
    let new = rule_edit_snapshot(new);
    let mut changed = Vec::new();
    if old.sport != new.sport {
        changed.push("sport".to_string());
    }
    if old.target != new.target {
        changed.push("target".to_string());
    }
    if old.dport != new.dport {
        changed.push("dport".to_string());
    }
    if old.protocol != new.protocol {
        changed.push("protocol".to_string());
    }
    if old.enabled != new.enabled {
        changed.push("enabled".to_string());
    }
    if old.snat_ip != new.snat_ip {
        changed.push("snat_ip".to_string());
    }
    if old.comment != new.comment {
        changed.push("comment".to_string());
    }
    changed
}

pub(crate) fn render_rule_edit_summary(rule: &NftCell) -> Vec<String> {
    let s = rule_edit_snapshot(rule);
    vec![
        format!("type: {}", s.rule_type),
        format!(
            "enabled: {}",
            if s.enabled { "enabled" } else { "disabled" }
        ),
        format!("sport: {}", s.sport),
        format!("target: {}", s.target),
        format!("dport: {}", s.dport),
        format!("protocol: {}", s.protocol),
        format!("ip_version: {}", s.ip_version),
        format!("snat_ip: {}", s.snat_ip),
        format!("comment: {}", s.comment.as_deref().unwrap_or("(无)")),
    ]
}

pub(crate) fn render_rule_edit_diff_summary(old: &NftCell, new: &NftCell) -> Vec<String> {
    let mut lines = vec!["修改前:".to_string()];
    lines.extend(
        render_rule_edit_summary(old)
            .into_iter()
            .map(|line| format!("  {line}")),
    );
    lines.push("修改后:".to_string());
    lines.extend(
        render_rule_edit_summary(new)
            .into_iter()
            .map(|line| format!("  {line}")),
    );
    let changed = changed_fields(old, new);
    lines.push(format!(
        "changed_fields: {}",
        if changed.is_empty() {
            "(无)".to_string()
        } else {
            changed.join(", ")
        }
    ));
    lines
}

fn render_rule_edit_unsupported_lines(rule: &NftCell) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("该字段当前不支持在编辑器中修改：ip_version，请通过重新添加规则处理。".to_string());
    lines.push(
        "该字段当前不支持在编辑器中修改：quota / access_control / egress_control / MSS 高级字段，请通过对应专用菜单处理。"
            .to_string(),
    );
    match rule {
        NftCell::Range { .. } => lines.push(
            "该字段当前不支持在编辑器中单独修改：端口段规则 dport 独立映射。目标端口段会随入口端口段保持一致。"
                .to_string(),
        ),
        NftCell::Redirect { .. } => lines.push(
            "该字段当前不支持在编辑器中修改：redirect 规则目标地址固定为 localhost。".to_string(),
        ),
        NftCell::Single { .. } | NftCell::Drop { .. } => {}
    }
    lines
}

pub(crate) fn rule_edit_snapshot(rule: &NftCell) -> RuleEditSnapshot {
    match rule {
        NftCell::Single {
            enabled,
            sport,
            dport,
            domain,
            protocol,
            ip_version,
            comment,
            ..
        } => RuleEditSnapshot {
            rule_type: "single".to_string(),
            sport: sport.to_string(),
            target: domain.clone(),
            dport: dport.to_string(),
            protocol: protocol.to_string(),
            ip_version: ip_version.to_string(),
            snat_ip: snat_ip_display(rule).to_string(),
            enabled: *enabled,
            comment: comment.clone(),
        },
        NftCell::Range {
            enabled,
            port_start,
            port_end,
            domain,
            protocol,
            ip_version,
            comment,
            ..
        } => RuleEditSnapshot {
            rule_type: "range".to_string(),
            sport: format!("{port_start}-{port_end}"),
            target: domain.clone(),
            dport: format!("{port_start}-{port_end}"),
            protocol: protocol.to_string(),
            ip_version: ip_version.to_string(),
            snat_ip: snat_ip_display(rule).to_string(),
            enabled: *enabled,
            comment: comment.clone(),
        },
        NftCell::Redirect {
            enabled,
            src_port,
            src_port_end,
            dst_port,
            protocol,
            ip_version,
            comment,
            ..
        } => RuleEditSnapshot {
            rule_type: "redirect".to_string(),
            sport: src_port_end
                .map(|end| format!("{src_port}-{end}"))
                .unwrap_or_else(|| src_port.to_string()),
            target: "localhost".to_string(),
            dport: dst_port.to_string(),
            protocol: protocol.to_string(),
            ip_version: ip_version.to_string(),
            snat_ip: "-".to_string(),
            enabled: *enabled,
            comment: comment.clone(),
        },
        NftCell::Drop {
            protocol, comment, ..
        } => RuleEditSnapshot {
            rule_type: "drop".to_string(),
            sport: "-".to_string(),
            target: "-".to_string(),
            dport: "-".to_string(),
            protocol: protocol.to_string(),
            ip_version: "-".to_string(),
            snat_ip: "-".to_string(),
            enabled: true,
            comment: comment.clone(),
        },
    }
}

pub(crate) fn rule_edit_audit_detail(
    rule_index: usize,
    old: &NftCell,
    new: &NftCell,
) -> serde_json::Value {
    let old_s = rule_edit_snapshot(old);
    let new_s = rule_edit_snapshot(new);
    let mut detail = json!({
        "rule_index": rule_index,
        "changed_fields": changed_fields(old, new),
    });
    if old_s.sport != new_s.sport {
        detail["old_sport"] = json!(old_s.sport);
        detail["new_sport"] = json!(new_s.sport);
    }
    if old_s.target != new_s.target {
        detail["old_target"] = json!(old_s.target);
        detail["new_target"] = json!(new_s.target);
    }
    if old_s.dport != new_s.dport {
        detail["old_dport"] = json!(old_s.dport);
        detail["new_dport"] = json!(new_s.dport);
    }
    if old_s.protocol != new_s.protocol {
        detail["old_protocol"] = json!(old_s.protocol);
        detail["new_protocol"] = json!(new_s.protocol);
    }
    if old_s.enabled != new_s.enabled {
        detail["old_enabled"] = json!(old_s.enabled);
        detail["new_enabled"] = json!(new_s.enabled);
    }
    if old_s.snat_ip != new_s.snat_ip {
        detail["old_snat_ip"] = json!(old_s.snat_ip);
        detail["new_snat_ip"] = json!(new_s.snat_ip);
    }
    if old_s.comment != new_s.comment {
        detail["old_comment"] = json!(old_s.comment);
        detail["new_comment"] = json!(new_s.comment);
    }
    detail
}

pub(crate) fn validate_rule_edit_conflicts(
    config: &TomlConfig,
    edited_index: usize,
    edited_rule: &NftCell,
) -> Result<(), String> {
    let conflicts = find_rule_edit_conflicts(config, edited_index, edited_rule);
    if conflicts.is_empty() {
        Ok(())
    } else {
        Err(format_rule_edit_conflict_lines(&conflicts).join("\n"))
    }
}

pub(crate) fn find_rule_edit_conflicts(
    config: &TomlConfig,
    edited_index: usize,
    edited_rule: &NftCell,
) -> Vec<RuleEditConflict> {
    let Some(edited) = rule_ingress(edited_rule) else {
        return Vec::new();
    };
    if !edited_rule.enabled() {
        return Vec::new();
    }
    config
        .rules
        .iter()
        .enumerate()
        .filter(|(idx, rule)| *idx != edited_index && rule.enabled())
        .filter_map(|(other_index, rule)| {
            let other = rule_ingress(rule)?;
            if edited.ports.overlaps(other.ports)
                && protocols_overlap(edited.protocol, other.protocol)
                && ip_versions_overlap(edited.ip_version, other.ip_version)
            {
                Some(RuleEditConflict {
                    other_index,
                    edited_ports: edited.ports,
                    other_ports: other.ports,
                    edited_protocol: edited.protocol,
                    other_protocol: other.protocol,
                    edited_ip_version: edited.ip_version,
                    other_ip_version: other.ip_version,
                })
            } else {
                None
            }
        })
        .collect()
}

pub(crate) fn format_rule_edit_conflict_lines(conflicts: &[RuleEditConflict]) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("入口端口 / 协议 / IP 版本与已有规则冲突：".to_string());
    for conflict in conflicts {
        lines.push(format!(
            "- 已有规则 {}: sport={} protocol={} ip_version={} 与新规则 sport={} protocol={} ip_version={} 重叠",
            conflict.other_index + 1,
            conflict.other_ports,
            conflict.other_protocol,
            conflict.other_ip_version,
            conflict.edited_ports,
            conflict.edited_protocol,
            conflict.edited_ip_version
        ));
    }
    lines.push("本次未保存，请改用其它入口端口、端口段或协议。".to_string());
    lines
}

pub(crate) fn rule_edit_requires_port_conflict_check(old: &NftCell, new: &NftCell) -> bool {
    let old_ingress = rule_ingress(old);
    let new_ingress = rule_ingress(new);
    match (old_ingress, new_ingress) {
        (Some(old_ingress), Some(new_ingress)) => {
            old_ingress.ports != new_ingress.ports
                || old_ingress.protocol != new_ingress.protocol
                || (!old.enabled() && new.enabled())
        }
        (None, Some(_)) => new.enabled(),
        _ => false,
    }
}

pub(super) fn editable_sport(rule: &NftCell) -> Option<PortRangeSpec> {
    match rule {
        NftCell::Single { sport, .. } => Some(PortRangeSpec::single(*sport)),
        NftCell::Range {
            port_start,
            port_end,
            ..
        } => Some(PortRangeSpec {
            start: *port_start,
            end: *port_end,
        }),
        NftCell::Redirect {
            src_port,
            src_port_end,
            ..
        } => Some(PortRangeSpec {
            start: *src_port,
            end: src_port_end.unwrap_or(*src_port),
        }),
        NftCell::Drop { .. } => None,
    }
}

pub(super) fn rule_ingress(rule: &NftCell) -> Option<RuleIngress> {
    match rule {
        NftCell::Single {
            sport,
            protocol,
            ip_version,
            ..
        } => Some(RuleIngress {
            ports: PortRangeSpec::single(*sport),
            protocol: *protocol,
            ip_version: *ip_version,
        }),
        NftCell::Range {
            port_start,
            port_end,
            protocol,
            ip_version,
            ..
        } => Some(RuleIngress {
            ports: PortRangeSpec {
                start: *port_start,
                end: *port_end,
            },
            protocol: *protocol,
            ip_version: *ip_version,
        }),
        NftCell::Redirect {
            src_port,
            src_port_end,
            protocol,
            ip_version,
            ..
        } => Some(RuleIngress {
            ports: PortRangeSpec {
                start: *src_port,
                end: src_port_end.unwrap_or(*src_port),
            },
            protocol: *protocol,
            ip_version: *ip_version,
        }),
        NftCell::Drop { .. } => None,
    }
}

fn protocols_overlap(left: Protocol, right: Protocol) -> bool {
    left == right || matches!(left, Protocol::All) || matches!(right, Protocol::All)
}

fn ip_versions_overlap(left: IpVersion, right: IpVersion) -> bool {
    left == right || matches!(left, IpVersion::All) || matches!(right, IpVersion::All)
}

pub(crate) fn rule_edit_confirmation_from_answer(answer: &str) -> RuleEditConfirmation {
    if matches!(answer.trim(), "y" | "Y") {
        RuleEditConfirmation::Save
    } else {
        RuleEditConfirmation::Cancel
    }
}

pub(crate) fn rule_edit_post_save_messages(config: &TomlConfig, rule_index: usize) -> Vec<String> {
    let mut lines = Vec::new();
    if !config.global.enabled {
        lines.push("提示：全局转发当前关闭，规则配置已保存，但不会立即生成转发规则。".to_string());
    }
    if config
        .rules
        .get(rule_index)
        .map(|rule| !rule.enabled())
        .unwrap_or(false)
    {
        lines.push("提示：该规则当前 disabled，不会生成 nft 规则。".to_string());
    }
    lines
}

fn audit_rule_edit_port_conflict_override(
    path: &str,
    rule_index: usize,
    port_start: u16,
    port_end: u16,
    protocol: Protocol,
    conflicts: &[PortConflict],
) {
    if conflicts.is_empty() {
        return;
    }
    let preview: Vec<serde_json::Value> = conflicts
        .iter()
        .take(10)
        .map(|conflict| {
            json!({
                "protocol": conflict.protocol,
                "state": conflict.state,
                "local_addr": conflict.local_addr,
                "port": conflict.port,
                "process": conflict.process,
            })
        })
        .collect();
    audit_cli(
        path,
        "rule.edit.port_conflict.override",
        AuditResult::Warn,
        json!({
            "rule_index": rule_index,
            "port_start": port_start,
            "port_end": port_end,
            "protocol": protocol.to_string(),
            "conflict_count": conflicts.len(),
            "conflicts_preview": preview,
        }),
    );
}

fn prune_last_good_cache_after_rule_edit(path: &str, config: &TomlConfig) {
    match prune_last_good_cache_for_config(config) {
        Ok(Some(result)) => {
            audit_cli(
                path,
                "last_good.prune",
                AuditResult::Ok,
                json!({
                    "trigger": "rule.edit",
                    "file": config.last_good.file,
                    "before": result.before,
                    "after": result.after,
                    "removed": result.removed,
                }),
            );
        }
        Ok(None) => {}
        Err(e) => {
            warn!(
                "rule.edit 后清理 stale last-good 缓存失败 ({}): {e}",
                config.last_good.file
            );
            eprintln!(
                "WARN: 清理 stale last-good 缓存失败（{}）：{e}",
                config.last_good.file
            );
        }
    }
}

pub(super) fn delete_rule_interactive(path: &str) -> io::Result<MenuOutcome> {
    let config = load_toml_config(path)?;
    if config.rules.is_empty() {
        println!("当前没有可删除规则");
        return Ok(MenuOutcome::Done);
    }
    for (index, rule) in config.rules.iter().enumerate() {
        println!("{}) {}", index + 1, format_rule(rule));
    }
    let Some(index) = prompt_index("请输入要删除的规则编号: ", config.rules.len())?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    delete_rule_at(path, config, index)
}

pub(super) fn delete_rule_at(
    path: &str,
    mut config: TomlConfig,
    index: usize,
) -> io::Result<MenuOutcome> {
    if index >= config.rules.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "规则 index 超出范围",
        ));
    }
    println!(
        "将删除规则 {}：{}",
        index + 1,
        format_rule(&config.rules[index])
    );
    if !confirm("危险操作：确认删除该规则? [y/N]: ")? {
        return Ok(MenuOutcome::Cancelled);
    }
    delete_rule(&mut config, index).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    save_toml_config(path, &config, "rule.delete")?;
    prune_last_good_cache_after_rule_delete(path, &config);
    audit_cli(
        path,
        "rule.delete",
        AuditResult::Ok,
        json!({"index": index}),
    );
    println!("已删除规则。");
    print_config_saved_hint(path, "rule.delete");
    Ok(MenuOutcome::Done)
}

fn prune_last_good_cache_after_rule_delete(path: &str, config: &TomlConfig) {
    match prune_last_good_cache_for_config(config) {
        Ok(Some(result)) => {
            audit_cli(
                path,
                "last_good.prune",
                AuditResult::Ok,
                json!({
                    "trigger": "rule.delete",
                    "file": config.last_good.file,
                    "before": result.before,
                    "after": result.after,
                    "removed": result.removed,
                }),
            );
        }
        Ok(None) => {}
        Err(e) => {
            warn!(
                "rule.delete 后清理 stale last-good 缓存失败 ({}): {e}",
                config.last_good.file
            );
            eprintln!(
                "WARN: 清理 stale last-good 缓存失败（{}）：{e}",
                config.last_good.file
            );
        }
    }
}

fn prune_last_good_cache_for_config(
    config: &TomlConfig,
) -> io::Result<Option<LastGoodPruneResult>> {
    if !config.last_good.enabled {
        return Ok(None);
    }
    let mut state = LastGoodState::try_load(&config.last_good.file)?;
    let identities = last_good::identities_from_rules(&config.rules);
    let result = state.prune_stale_rules(&identities);
    if !result.changed {
        return Ok(None);
    }
    state.save(&config.last_good.file)?;
    Ok(Some(result))
}

fn append_new_rule(config: &mut TomlConfig, rule: NftCell) -> Result<(), String> {
    rule.validate()?;
    rule.validate_target_ip_version()?;
    validate_rule_edit_conflicts(config, config.rules.len(), &rule)?;
    config.rules.push(rule);
    Ok(())
}

pub(crate) fn add_single_rule(
    config: &mut TomlConfig,
    sport: u16,
    dport: u16,
    domain: String,
    protocol: Protocol,
    ip_version: IpVersion,
    extras: RuleExtras,
) -> Result<(), String> {
    let rule = NftCell::Single {
        enabled: true,
        sport,
        dport,
        domain,
        protocol,
        ip_version,
        snat_ip: extras.snat_ip,
        comment: extras.comment,
        quota_enabled: false,
        quota_bytes: 0,
        quota_period: nat_common::QuotaPeriod::default(),
        quota_action: nat_common::QuotaAction::default(),
    };
    append_new_rule(config, rule)
}

pub(crate) fn add_range_rule(
    config: &mut TomlConfig,
    port_start: u16,
    port_end: u16,
    domain: String,
    protocol: Protocol,
    ip_version: IpVersion,
    extras: RuleExtras,
) -> Result<(), String> {
    let rule = NftCell::Range {
        enabled: true,
        port_start,
        port_end,
        domain,
        protocol,
        ip_version,
        snat_ip: extras.snat_ip,
        comment: extras.comment,
        quota_enabled: false,
        quota_bytes: 0,
        quota_period: nat_common::QuotaPeriod::default(),
        quota_action: nat_common::QuotaAction::default(),
    };
    append_new_rule(config, rule)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RuleExtras {
    pub snat_ip: Option<String>,
    pub comment: Option<String>,
}

pub(crate) fn delete_rule(config: &mut TomlConfig, index: usize) -> Result<NftCell, String> {
    if index >= config.rules.len() {
        return Err("规则 index 超出范围".to_string());
    }
    Ok(config.rules.remove(index))
}

pub(super) fn toggle_rule_interactive(path: &str) -> Result<(), io::Error> {
    let config = load_toml_config(path)?;
    if config.rules.is_empty() {
        println!("当前没有转发规则。");
        wait_enter_to_return()?;
        return Ok(());
    }

    println!("当前规则：");
    for (index, rule) in config.rules.iter().enumerate() {
        println!(
            "{}) [{}] {}",
            index + 1,
            rule_status(rule),
            format_rule(rule)
        );
    }
    println!("0) 返回");

    let Some(index) = prompt_index("请选择规则编号: ", config.rules.len())? else {
        return Ok(());
    };
    toggle_rule_at(path, config, index)
}

pub(super) fn toggle_rule_at(
    path: &str,
    config: TomlConfig,
    rule_index: usize,
) -> Result<(), io::Error> {
    let Some(rule) = config.rules.get(rule_index) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "规则编号超出范围",
        ));
    };

    println!("当前规则：");
    println!("{}", format_rule_details(rule));
    println!("当前状态：{}", rule_status(rule));
    println!("请选择操作：");
    println!("1) 启用此规则");
    println!("2) 禁用此规则");
    println!("0) 返回");
    let Some(action) = prompt_index("请选择操作: ", 2)? else {
        return Ok(());
    };
    let enabled = action == 0;
    batch::toggle(path, config, [rule_index].into(), enabled, false)
}

pub(crate) fn parse_port(value: &str) -> Result<u16, io::Error> {
    let port = value
        .trim()
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "端口必须是 1-65535"))?;
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "端口必须是 1-65535",
        ));
    }
    Ok(port)
}

pub(crate) fn parse_protocol(value: &str) -> Result<Protocol, io::Error> {
    let value = if value.trim().is_empty() {
        "tcp"
    } else {
        value.trim()
    };
    match value {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "all" => Ok(Protocol::All),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protocol 只能是 tcp/udp/all",
        )),
    }
}

pub(crate) fn parse_ip_version(value: &str) -> Result<IpVersion, io::Error> {
    let value = if value.trim().is_empty() {
        "ipv4"
    } else {
        value.trim()
    };
    match value {
        "ipv4" => Ok(IpVersion::V4),
        "ipv6" => Ok(IpVersion::V6),
        "all" => Ok(IpVersion::All),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ip_version 只能是 ipv4/ipv6/all",
        )),
    }
}

fn print_snat_ip_hint() {
    println!("SNAT IP:");
    println!("  留空 = 使用全局/默认 SNAT");
    println!("  填写 = 该规则转发流量固定 SNAT 到指定 IPv4");
}

fn prompt_new_rule_extras(
    ip_version: IpVersion,
    mut read: impl FnMut(&str) -> Result<String, io::Error>,
) -> io::Result<Option<RuleExtras>> {
    let snat_ip = if ip_version == IpVersion::V4 {
        print_snat_ip_hint();
        println!("不需要固定出口时直接按回车；规则备注在下一步填写。");
        loop {
            let Some(value) =
                read_new_rule_line("固定出口 IPv4 snat_ip [可选，留空默认]: ", &mut read)?
            else {
                return Ok(None);
            };
            match parse_optional_snat_ip(&value) {
                Ok(snat_ip) => break snat_ip,
                Err(e) => println!("输入无效：{e}。请重新输入 IPv4，或直接回车使用默认出口。"),
            }
        }
    } else {
        println!("仅 IPv4 规则支持固定出口，当前规则使用默认出口。");
        None
    };
    let Some(value) = read_new_rule_line("规则备注 comment [可留空]: ", read)? else {
        return Ok(None);
    };
    Ok(Some(RuleExtras {
        snat_ip,
        comment: parse_optional_comment(&value),
    }))
}

pub(crate) fn parse_optional_snat_ip(value: &str) -> Result<Option<String>, io::Error> {
    if value.is_empty() {
        return Ok(None);
    }
    if value != value.trim() || value.contains(char::is_whitespace) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("snat_ip 必须是合法 IPv4 地址，收到: {value}"),
        ));
    }
    match value.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => Ok(Some(value.to_string())),
        Ok(IpAddr::V6(_)) | Err(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("snat_ip 必须是合法 IPv4 地址，收到: {value}"),
        )),
    }
}

fn parse_optional_comment(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

pub(crate) fn format_rule(rule: &NftCell) -> String {
    match rule {
        NftCell::Single {
            sport,
            dport,
            domain,
            protocol,
            comment,
            ..
        } => format!(
            "{sport} -> {domain}:{dport}/{protocol} snat_ip={}{}",
            snat_ip_display(rule),
            format_comment(comment)
        ),
        NftCell::Range {
            port_start,
            port_end,
            domain,
            protocol,
            comment,
            ..
        } => format!(
            "{port_start}-{port_end} -> {domain}:{port_start}-{port_end}/{protocol} snat_ip={}{}",
            snat_ip_display(rule),
            format_comment(comment)
        ),
        NftCell::Redirect {
            src_port,
            src_port_end,
            dst_port,
            protocol,
            comment,
            ..
        } => {
            let sport = src_port_end
                .map(|end| format!("{src_port}-{end}"))
                .unwrap_or_else(|| src_port.to_string());
            format!(
                "{sport} -> localhost:{dst_port}/{protocol}{}",
                format_comment(comment)
            )
        }
        NftCell::Drop { comment, .. } => {
            format!("DROP {}", format_comment(comment))
        }
    }
}

pub(super) fn rule_status(rule: &NftCell) -> &'static str {
    if rule.enabled() { "启用" } else { "禁用" }
}

pub(super) fn snat_ip_display(rule: &NftCell) -> &str {
    rule.snat_ip().unwrap_or("default")
}

fn format_rule_details(rule: &NftCell) -> String {
    match rule {
        NftCell::Single {
            sport,
            dport,
            domain,
            protocol,
            ip_version,
            comment,
            ..
        } => format!(
            "comment: {}\nsport: {sport}\ntarget: {domain}\ndport: {dport}\nprotocol: {protocol}\nip_version: {ip_version}\nsnat_ip: {}",
            comment.as_deref().unwrap_or("(无)"),
            snat_ip_display(rule)
        ),
        NftCell::Range {
            port_start,
            port_end,
            domain,
            protocol,
            ip_version,
            comment,
            ..
        } => format!(
            "comment: {}\nsport: {port_start}-{port_end}\ntarget: {domain}\ndport: {port_start}-{port_end}\nprotocol: {protocol}\nip_version: {ip_version}\nsnat_ip: {}",
            comment.as_deref().unwrap_or("(无)"),
            snat_ip_display(rule)
        ),
        NftCell::Redirect {
            src_port,
            src_port_end,
            dst_port,
            protocol,
            ip_version,
            comment,
            ..
        } => {
            let sport = src_port_end
                .map(|end| format!("{src_port}-{end}"))
                .unwrap_or_else(|| src_port.to_string());
            format!(
                "comment: {}\nsport: {sport}\ntarget: localhost\ndport: {dst_port}\nprotocol: {protocol}\nip_version: {ip_version}",
                comment.as_deref().unwrap_or("(无)")
            )
        }
        NftCell::Drop { comment, .. } => format!(
            "comment: {}\ntype: drop",
            comment.as_deref().unwrap_or("(无)")
        ),
    }
}

fn format_comment(comment: &Option<String>) -> String {
    comment
        .as_ref()
        .map(|comment| format!(" comment={comment}"))
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
