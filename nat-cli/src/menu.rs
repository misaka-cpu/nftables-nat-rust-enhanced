mod audit_view;
mod backup;
mod batch;
mod connectivity;
mod ddns;
mod maintenance;
mod network;
mod rule_search;
mod rules;
mod security;
mod stats;
mod telegram;
mod update;
mod view;
mod whitelist;

use chrono::Local;
use nat_common::audit::{self, AuditResult};
use nat_common::{AuditConfig, TomlConfig};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Write};

use audit_view::view_audit_log_interactive;
// 配额自动禁用也要通过同一入口备份并写回配置。
pub(crate) use backup::safe_write_config_to;
use backup::{backup_config, restore_config_interactive, save_toml_config};
use connectivity::test_forward_interactive;
use ddns::refresh_ddns_interactive;
use maintenance::uninstall_menu;
use network::advanced_network_menu;
use rules::{
    add_range_interactive, add_single_interactive, delete_rule_interactive, edit_rule_interactive,
    toggle_rule_interactive,
};
use security::{access_control_menu, egress_control_menu, geoip_menu, show_recent_source_design};
use stats::stats_menu;
use telegram::bbr_telegram_menu;
use update::update_menu;
use view::{show_nft_rules, show_rules};

const NAT_BIN_PATH: &str = "/usr/local/bin/nat";

const DEFAULT_TOML_CONFIG: &str = "/etc/nat.toml";
const CONFIG_BACKUP_DIR: &str = "/etc/nftables-nat/backups/config";

pub fn run_menu(config_path: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let config_path = config_path.unwrap_or(DEFAULT_TOML_CONFIG);
    let mut last_manual_refresh: Option<chrono::DateTime<Local>> = None;
    if !interactive_menu_available() {
        return Err("当前环境不支持交互式菜单，请在终端中运行 nat --menu。".into());
    }
    loop {
        clear_screen();
        print_menu();
        let choice = prompt("请选择操作: ")?;
        if is_menu_refresh_command(&choice) || choice.trim().is_empty() {
            continue;
        }
        if matches!(choice.trim(), "0" | "q" | "Q" | "quit" | "exit") {
            break;
        }
        let mut should_wait = true;
        let mut finish = |result: io::Result<MenuOutcome>| {
            should_wait = !matches!(result, Ok(MenuOutcome::Cancelled));
            result.map(|_| ()).map_err(Into::into)
        };
        let result: Result<(), Box<dyn std::error::Error>> = match choice.trim() {
            "1" => {
                should_wait = false;
                show_rules(config_path).map_err(Into::into)
            }
            "2" | "3" => {
                println!("0) 返回主菜单（输入 0 或 q 放弃本次添加）");
                let result = if choice.trim() == "2" {
                    add_single_interactive(config_path)
                } else {
                    add_range_interactive(config_path)
                };
                finish(result)
            }
            "4" => finish(edit_rule_interactive(config_path)),
            "5" => finish(delete_rule_interactive(config_path)),
            "6" => {
                let result = toggle_rule_interactive(config_path);
                should_wait = result.is_err();
                result.map_err(Into::into)
            }
            "7" => show_nft_rules().map_err(Into::into),
            "8" => {
                should_wait = false;
                stats_menu(config_path).map_err(Into::into)
            }
            "9" => finish(refresh_ddns_interactive(
                config_path,
                &mut last_manual_refresh,
            )),
            "10" => match backup_config(config_path) {
                Ok(backup) => {
                    audit_cli(
                        config_path,
                        "backup.create",
                        AuditResult::Ok,
                        json!({"backup": backup.display().to_string(), "trigger": "manual"}),
                    );
                    println!("已备份: {}", backup.display());
                    Ok(())
                }
                Err(e) => Err(e.into()),
            },
            "11" => finish(restore_config_interactive(config_path)),
            "12" => {
                should_wait = false;
                access_control_menu(config_path).map_err(Into::into)
            }
            "13" => {
                should_wait = false;
                geoip_menu(config_path).map_err(Into::into)
            }
            "14" => {
                should_wait = false;
                egress_control_menu(config_path).map_err(Into::into)
            }
            "15" => {
                show_recent_source_design();
                Ok(())
            }
            "16" => {
                should_wait = false;
                bbr_telegram_menu(config_path).map_err(Into::into)
            }
            "17" => {
                should_wait = false;
                test_forward_interactive(config_path).map_err(Into::into)
            }
            "18" => {
                should_wait = false;
                update_menu(config_path).map_err(Into::into)
            }
            "19" => {
                should_wait = false;
                uninstall_menu(config_path).map_err(Into::into)
            }
            "20" => {
                should_wait = false;
                advanced_network_menu(config_path).map_err(Into::into)
            }
            "21" => {
                // view_audit_log_interactive 内部已经调用一次 wait_enter_to_return；
                // 主循环再叠加一次会让用户感觉「按 Enter → 空白 → 再按 Enter」。
                should_wait = false;
                view_audit_log_interactive(config_path).map_err(Into::into)
            }
            "22" => {
                let result = rule_search::search_rules_interactive(config_path);
                should_wait = result.is_err();
                result.map_err(Into::into)
            }
            "23" => {
                let result = batch::interactive(config_path);
                should_wait = result.is_err();
                result.map_err(Into::into)
            }
            _ => {
                println!("未知选项: {}", choice.trim());
                Ok(())
            }
        };
        if let Err(e) = result {
            println!("操作失败: {e}");
            should_wait = true;
        }
        if should_wait {
            wait_enter_to_continue()?;
        }
    }
    Ok(())
}

fn clear_screen() {
    if io::stdout().is_terminal() {
        print!("\x1B[2J\x1B[H");
        let _ = io::stdout().flush();
    }
}

fn wait_enter_to_continue() -> Result<(), io::Error> {
    let _ = prompt("按 Enter 返回主菜单...")?;
    Ok(())
}

fn wait_enter_to_return() -> Result<(), io::Error> {
    let _ = prompt("按 Enter 返回...")?;
    clear_screen();
    Ok(())
}

/// 子菜单 / 子动作的结果。
/// - `Done`：函数展示了内容或完成了配置改写；调用方可以再追加一次 `wait_enter_to_return`，
///   但**不强制**：很多自管 wait 的函数会自己调一次。
/// - `Cancelled`：用户选择 0 / 取消，函数没有展示信息，调用方**不应再要求按 Enter**。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MenuOutcome {
    Done,
    Cancelled,
}

fn print_menu() {
    println!(
        r#"====================================
{title}
====================================
1) 查看当前转发规则
2) 添加单端口转发
3) 添加端口段转发
4) 编辑现有转发规则
5) 删除转发规则
6) 启用 / 禁用规则
7) 查看当前 nft 规则
8) 查看 Stats 流量统计
9) 手动刷新 DDNS / 查看域名状态
10) 备份当前配置
11) 从备份恢复配置
12) 白名单 / 黑名单管理
13) GeoIP / CN IP 限制
14) 出口目标限制
15) 最近来源 IP 观察（手动排查）
16) BBR / Telegram 状态
17) 测试转发规则连通性
18) 一键更新本项目
19) 卸载 / 清理本项目
20) 高级网络设置 (SNAT / MSS clamp)
21) 查看审计日志
22) 搜索 / 复制转发规则
23) 批量启用 / 禁用转发规则
0) 退出
子菜单中 0 返回，q 取消。可填 0 的设置以输入提示为准。
===================================="#,
        title = main_menu_title(),
    );
}

/// 拼出主菜单标题：`nft-nat-rust <版本号>`。版本来自 [`nat_common::build_version`]，
/// 与 `nat --version` 同一来源；未注入版本时显示 `dev`。
fn main_menu_title() -> String {
    let raw = nat_common::build_version();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
        "nft-nat-rust dev".to_string()
    } else {
        format!("nft-nat-rust {trimmed}")
    }
}

fn prompt(label: &str) -> Result<String, io::Error> {
    if let Ok(mut tty) = OpenOptions::new().read(true).write(true).open("/dev/tty") {
        tty.write_all(label.as_bytes())?;
        tty.flush()?;
        let mut reader = io::BufReader::new(tty);
        let mut value = String::new();
        let bytes = reader.read_line(&mut value)?;
        if bytes == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stdin EOF"));
        }
        return Ok(value.trim().to_string());
    }
    if !io::stdin().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "当前环境不支持交互式菜单，请在终端中运行 nat --menu。",
        ));
    }
    print!("{label}");
    io::stdout().flush()?;
    let mut value = String::new();
    let bytes = io::stdin().read_line(&mut value)?;
    if bytes == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stdin EOF"));
    }
    Ok(value.trim().to_string())
}

fn interactive_menu_available() -> bool {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
        || io::stdin().is_terminal()
}

fn is_menu_refresh_command(value: &str) -> bool {
    matches!(
        value.trim(),
        "nat --menu" | "nat menu" | "menu" | "main" | "m"
    )
}

fn config_changed() -> io::Error {
    io::Error::other("配置已被其他操作修改，本次未保存。请重新进入菜单后再试。")
}

fn load_toml_config(path: &str) -> Result<TomlConfig, io::Error> {
    let content = fs::read_to_string(path)?;
    let mut config = TomlConfig::from_toml_str(&content)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    config.source_revision = nat_common::stable_script_hash(&content);
    Ok(config)
}

/// 从配置路径加载 AuditConfig；解析失败时回退到默认值（保证 audit 永不阻塞主流程）
fn audit_config_from(path: &str) -> AuditConfig {
    load_toml_config(path).map(|c| c.audit).unwrap_or_default()
}

/// 写一条 CLI 触发的 audit 事件；失败仅 WARN，不返回 Err
fn audit_cli(path: &str, action: &str, result: AuditResult, detail: serde_json::Value) {
    audit::log_event(&audit_config_from(path), action, result, detail);
}

fn is_cancel(value: &str) -> bool {
    matches!(value.trim(), "0" | "q" | "Q")
}

fn prompt_field<T>(label: &str, parse: impl Fn(&str) -> io::Result<T>) -> io::Result<Option<T>> {
    prompt_checked(label, false, prompt, parse)
}

fn prompt_allow_zero<T>(
    label: &str,
    parse: impl Fn(&str) -> io::Result<T>,
) -> io::Result<Option<T>> {
    prompt_checked(label, true, prompt, parse)
}

fn prompt_checked<T>(
    label: &str,
    allow_zero: bool,
    mut read: impl FnMut(&str) -> io::Result<String>,
    parse: impl Fn(&str) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let hint = if allow_zero {
        "q 取消，0 为有效值"
    } else {
        "0 返回，q 取消"
    };
    let label = format!("[{hint}] {label}");
    loop {
        let value = match read(&label) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            result => result?,
        };
        if is_cancel(&value) && !(allow_zero && value.trim() == "0") {
            return Ok(None);
        }
        match parse(&value) {
            Ok(parsed) => return Ok(Some(parsed)),
            Err(e) => println!("输入无效：{e}。请重新输入。"),
        }
    }
}

// 仅在菜单边界把 1 起编号转成数组下标，不改内部规则 ID。
fn prompt_index(label: &str, len: usize) -> io::Result<Option<usize>> {
    if len == 0 {
        return Ok(None);
    }
    prompt_field(label, |value| {
        if value.is_empty() {
            return Ok(None);
        }
        let number = parse_index(value)?;
        if !(1..=len).contains(&number) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("编号必须在 1 到 {len} 之间"),
            ));
        }
        Ok(Some(number - 1))
    })
    .map(Option::flatten)
}

fn parse_index(value: &str) -> Result<usize, io::Error> {
    value
        .trim()
        .parse::<usize>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "编号必须是数字"))
}

fn confirm(label: &str) -> Result<bool, io::Error> {
    let value = prompt(label)?;
    Ok(matches!(value.as_str(), "y" | "Y"))
}

fn enabled_label(flag: bool) -> &'static str {
    if flag { "enabled" } else { "disabled" }
}

/// 配置保存后的提示。
/// - 影响 nft 规则的 reason（rule.* / access_control.* / geoip.* / egress.* / snat.* / mss_clamp.* / backup.restore / quota.auto_disable）
///   显示完整 nft 自动应用提示 + systemctl restart / nft list / journalctl 排查命令。
/// - 不影响 nft 的 reason（telegram.* / ui.* / audit.*）只显示安全写入摘要，明确说明
///   "无需等待 nft 应用"，避免误导用户。
fn print_config_saved_hint(path: &str, reason: &str) {
    if reason_affects_nft(reason) {
        print_nft_affecting_save_hint(path, reason);
    } else {
        print_non_nft_save_hint(path, reason);
    }
}

/// 哪些 reason 会改变 nft 规则。命中列表里的 reason → 显示 nft 自动应用提示；
/// 不命中（例如 telegram.* / ui.* / audit.*）→ 显示简短提示，不引导用户去 restart nat。
pub(crate) fn reason_affects_nft(reason: &str) -> bool {
    matches!(
        reason,
        "rule.add.single"
            | "rule.add.range"
            | "rule.edit"
            | "rule.delete"
            | "rule.toggle"
            | "rule.copy"
            | "rule.batch.toggle"
            | "global.enabled.update"
            | "access_control.update"
            | "access_control.ssh_source.add"
            | "dynamic_whitelist.domain.add"
            | "dynamic_whitelist.domain.delete"
            | "dynamic_whitelist.domain.toggle"
            | "dynamic_whitelist.cidr_expand.update"
            | "geoip.forward.update"
            | "geoip.ssh.update"
            | "geoip.ssh.port.update"
            | "geoip.update_interval.update"
            | "egress_control.update"
            | "egress.add"
            | "egress.delete"
            | "snat.mode.update"
            | "snat.fixed_source_ip.update"
            | "mss_clamp.toggle"
            | "mss_clamp.size.update"
            | "backup.restore"
            | "quota.auto_disable"
            | "quota.config.update"
            | "stats.mode.update"
    )
}

fn print_nft_affecting_save_hint(path: &str, reason: &str) {
    for line in format_nft_affecting_save_hint_lines(path, reason) {
        println!("{line}");
    }
}

fn print_non_nft_save_hint(path: &str, reason: &str) {
    for line in format_non_nft_save_hint_lines(path, reason) {
        println!("{line}");
    }
}

/// 影响 nft 规则的保存提示文本（按行返回，便于单元测试断言）。
pub(crate) fn format_nft_affecting_save_hint_lines(path: &str, reason: &str) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "已安全保存配置到 {path}（备份 → 临时文件 + fsync → rename）。"
    ));
    lines.push(format!(
        "备份目录：{CONFIG_BACKUP_DIR}/（按 reason 命名，权限 0600）。"
    ));
    if reason == "rule.delete" {
        lines.push("如需撤销删除，可从主菜单 11 恢复整份配置。".to_string());
    }
    lines.push("nat.service 通常会自动检测配置变化，并通过安全流程应用规则。".to_string());
    lines.push("安全流程包括：nft -c 检查、备份当前规则、应用失败自动回滚。".to_string());
    lines.push("本工具不会直接绕过安全流程执行 nft -f。".to_string());
    let interval_secs = load_toml_config(path)
        .ok()
        .map(|c| c.ddns.refresh_interval_seconds);
    match interval_secs {
        Some(secs) => {
            lines.push(format!(
                "当前自动检测 / 刷新间隔：{secs} 秒（ddns.refresh_interval_seconds）。"
            ));
        }
        None => {
            lines.push(
                "当前自动检测 / 刷新间隔：默认 300 秒（无法读取 ddns.refresh_interval_seconds）。"
                    .to_string(),
            );
        }
    }
    lines.push(
        "如果刚改完配置后立即测试显示 nft 未应用，请等待一个检测周期后刷新；这通常不是 bug。"
            .to_string(),
    );
    lines.push("如需立即尝试应用，可手动执行：".to_string());
    lines.push("  systemctl restart nat".to_string());
    lines.push("确认当前规则是否已应用：".to_string());
    lines.push("  nft list table ip self-nat".to_string());
    lines.push("  nft list table ip self-filter".to_string());
    lines.push("  journalctl -u nat -n 120 --no-pager".to_string());
    lines
}

/// 不影响 nft 规则的保存提示文本（telegram / ui / audit 等）。
/// 不引导用户去 `systemctl restart nat` 或 `nft list table`，避免误以为需要等 nft apply。
pub(crate) fn format_non_nft_save_hint_lines(path: &str, reason: &str) -> Vec<String> {
    let mut lines = Vec::new();
    if reason.starts_with("telegram.") {
        lines.push(format!(
            "Telegram 配置已安全保存到 {path}，状态页默认不会明文显示 bot_token。"
        ));
    } else {
        lines.push(format!("配置已安全保存到 {path}。"));
    }
    lines.push(format!(
        "备份目录：{CONFIG_BACKUP_DIR}/（按 reason 命名，权限 0600）。"
    ));
    lines.push("该配置不会改变 nft 转发规则，无需等待 nft 应用。".to_string());
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
