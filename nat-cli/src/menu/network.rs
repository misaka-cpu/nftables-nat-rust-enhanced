//! 高级网络设置、时间与 NTP、全局诊断。

use nat_common::audit::{self, AuditResult};
use nat_common::last_good::LastGoodState;
use nat_common::{
    AuditConfig, MSS_CLAMP_MAX, MSS_CLAMP_MIN, MssClampConfig, SnatConfig, SnatMode, TomlConfig,
    format_cli_time_with,
};
use serde_json::json;
use std::io;
use std::process::Command;

use super::security::format_combined_policy_status;
use super::{
    MenuOutcome, audit_cli, audit_config_from, confirm, enabled_label, is_cancel,
    is_menu_refresh_command, load_toml_config, print_config_saved_hint, prompt, prompt_field,
    save_toml_config, wait_enter_to_return,
};

/// 「全局诊断状态」聚合页：完整组合策略 + 完整 last-good 状态缓存。
/// 共用给「查看当前转发规则 → d」和「高级网络设置 → 查看全局诊断状态」。
pub(crate) fn render_global_diagnostics_lines(config: &TomlConfig) -> Vec<String> {
    let mut lines = format_combined_policy_status(config);
    lines.push(String::new());
    lines.extend(format_last_good_status(config));
    lines
}

/// 把 last-good 缓存状态摘要追加到状态展示页
pub(crate) fn format_last_good_status(config: &TomlConfig) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("------------------------------------".to_string());
    lines.push("last-good 状态缓存".to_string());
    lines.push("------------------------------------".to_string());
    lines.push(format!(
        "enabled: {} use_last_good_on_dns_failure: {}",
        config.last_good.enabled, config.last_good.use_last_good_on_dns_failure
    ));
    lines.push(format!("file: {}", config.last_good.file));
    let state = LastGoodState::load(&config.last_good.file);
    lines.push(format!("规则缓存数量: {}", state.rules.len()));
    match state.last_success_at {
        Some(ts) => lines.push(format!(
            "最近成功应用时间: {}",
            format_cli_time_with(ts, &config.ui)
        )),
        None => lines.push("最近成功应用时间: (无)".to_string()),
    }
    for rule in &state.rules {
        let comment = rule.comment.clone().unwrap_or_else(|| "-".to_string());
        lines.push(format!(
            "  {} ({}) domain={} last_good_ip={} resolved_at={} egress={} status={}",
            rule.rule_id,
            comment,
            rule.domain,
            rule.last_good_ip,
            format_cli_time_with(rule.last_resolved_at, &config.ui),
            rule.egress_allowed,
            rule.last_apply_status,
        ));
    }
    lines
}

pub(super) fn advanced_network_menu(config_path: &str) -> Result<(), io::Error> {
    loop {
        let config = match load_toml_config(config_path) {
            Ok(c) => c,
            Err(e) => {
                println!("读取配置失败: {e}");
                wait_enter_to_return()?;
                return Ok(());
            }
        };
        print_advanced_network_status(&config);
        println!(
            r#"====================================
高级网络设置 (SNAT / MSS clamp)
====================================
1) 查看 SNAT / MSS 状态
2) 设置 SNAT 模式
3) 设置 fixed SNAT 源 IP
4) 启用 / 禁用 MSS clamp
5) 设置 MSS clamp size
6) 时间 / NTP 状态检查
7) 查看全局诊断状态
8) 全局转发开关
0) 返回主菜单
===================================="#
        );
        let choice = prompt("请选择操作: ")?;
        let outcome = match choice.trim() {
            "1" => MenuOutcome::Done,
            "2" => set_snat_mode_interactive(config_path)?,
            "3" => set_snat_fixed_source_ip_interactive(config_path)?,
            "4" => toggle_mss_clamp_interactive(config_path)?,
            "5" => set_mss_clamp_size_interactive(config_path)?,
            "6" => {
                time_status_interactive(config_path)?;
                continue;
            }
            "7" => {
                println!();
                for line in render_global_diagnostics_lines(&config) {
                    println!("{line}");
                }
                MenuOutcome::Done
            }
            "8" => {
                global_forwarding_menu(config_path)?;
                continue;
            }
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

/// 时间 / NTP 状态检查页面（v0.4.2 重构为子菜单）。
///
/// 始终遵守：
/// - **不默认修改系统时间，不默认修改系统时区**
/// - 设置 CLI 展示时区只写 `/etc/nat.toml [ui]`，**不改系统**
/// - 启用系统 NTP 需要 y/N 二次确认，调用 `timedatectl set-ntp true`
/// - timedatectl 不存在 → 友好提示，不报错
fn time_status_interactive(config_path: &str) -> Result<(), io::Error> {
    loop {
        let config = load_toml_config(config_path).ok();
        print_time_status_overview(config.as_ref());
        println!(
            r#"====================================
时间 / NTP 状态检查
====================================
1) 查看时间 / NTP 状态（默认）
2) 设置 CLI 展示时区
3) 显示修改系统时区命令
4) 尝试启用系统 NTP
0) 返回"#
        );
        let choice = prompt("请选择: ")?;
        let outcome = match choice.trim() {
            "" | "1" => MenuOutcome::Done,
            "2" => set_cli_display_timezone_interactive(config_path)?,
            "3" => {
                show_set_system_timezone_command();
                MenuOutcome::Done
            }
            "4" => try_enable_system_ntp_interactive()?,
            value if is_cancel(value) => break,
            value if is_menu_refresh_command(value) => break,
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

fn print_time_status_overview(config: Option<&TomlConfig>) {
    let ui = config.map(|c| c.ui.clone()).unwrap_or_default();
    let now_utc = chrono::Utc::now();
    let local_now = chrono::Local::now();
    println!("====================================");
    println!("时间 / NTP 状态");
    println!("====================================");
    println!(
        "系统本地时间：{}",
        local_now.format("%Y-%m-%d %H:%M:%S %Z (%:z)")
    );
    println!("UTC 时间：{}", now_utc.format("%Y-%m-%d %H:%M:%S UTC"));
    println!(
        "CLI 展示时间：{} (时区 {})",
        nat_common::format_cli_time_with(now_utc, &ui),
        ui.timezone
    );
    let timedatectl_tz = run_timedatectl_status()
        .and_then(|stdout| parse_timedatectl_field(&stdout, "Time zone").map(|v| (stdout, v)));
    let (timedatectl_stdout, system_tz) = match timedatectl_tz {
        Some((stdout, tz)) => (Some(stdout), Some(tz)),
        None => (run_timedatectl_status(), None),
    };
    match &system_tz {
        Some(tz) => println!("当前系统时区：{tz}"),
        None => println!("当前系统时区：(timedatectl 不可用或字段缺失)"),
    }
    println!("CLI 展示时区：{}", ui.timezone);
    if let Some(sys_tz) = system_tz.as_deref()
        && !sys_tz.starts_with(&ui.timezone)
        && !ui
            .timezone
            .starts_with(sys_tz.split_whitespace().next().unwrap_or(""))
    {
        println!();
        println!("提示：系统时区与 CLI 展示时区不同。这不会影响 nft 转发；");
        println!("如果你希望日志和系统时间一致，可修改系统时区或 CLI 展示时区。");
        println!("修改系统时区命令请见 3)；修改 CLI 展示时区请见 2)。");
    }
    println!();
    if let Some(stdout) = timedatectl_stdout {
        let ntp_service = parse_timedatectl_field(&stdout, "NTP service")
            .or_else(|| parse_timedatectl_field(&stdout, "Network time on"));
        let synchronized = parse_timedatectl_field(&stdout, "System clock synchronized");
        println!("timedatectl 可用：是");
        println!(
            "NTP 服务：{}",
            ntp_service.as_deref().unwrap_or("(未知字段)")
        );
        println!(
            "System clock synchronized：{}",
            synchronized.as_deref().unwrap_or("(未知字段)")
        );
    } else {
        println!("timedatectl 可用：否（可能未安装 systemd 工具）");
        println!("本项目不会自动安装任何依赖；如需 NTP，请使用你的发行版自带的工具自行配置。");
    }
    println!();
    println!("nft 转发本身不依赖系统时区。但以下功能建议系统时间准确：");
    println!("  - Stats daily/monthly 滚动重置");
    println!("  - quota 周期判断 / 通知去重");
    println!("  - audit log 时间戳");
    println!("  - last-good 上次成功解析时间");
    println!("  - Telegram 通知 / TLS 下载（release 或 cn4.nft）");
    println!("CLI 展示时区只影响显示，不改变系统时区。");
}

/// 调一次 `timedatectl status`，stdout 字符串。失败返回 None（不区分原因，调用方自行说明）。
fn run_timedatectl_status() -> Option<String> {
    match Command::new("timedatectl").arg("status").output() {
        Ok(out) if out.status.success() => Some(String::from_utf8_lossy(&out.stdout).to_string()),
        _ => None,
    }
}

/// `[ui] timezone` 子菜单：写入 `/etc/nat.toml`，非法 timezone 不保存。
fn set_cli_display_timezone_interactive(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    println!("当前 CLI 展示时区：{}", config.ui.timezone);
    println!("允许输入合法 IANA 时区名，例如：");
    println!("  Asia/Shanghai");
    println!("  UTC");
    println!("  America/Chicago");
    println!("更多时区可在系统执行 `timedatectl list-timezones` 查看。");
    let Some(raw) = prompt_field(
        "请输入新的 CLI 展示时区（留空取消）: ",
        |value| {
            if !value.is_empty() {
                nat_common::validate_iana_timezone(value)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            }
            Ok(value.to_owned())
        },
    )?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    if raw.is_empty() {
        return Ok(MenuOutcome::Cancelled);
    }
    config.ui.timezone = raw;
    if let Err(e) = config.ui.validate() {
        println!("校验失败，未保存：{e}");
        return Ok(MenuOutcome::Done);
    }
    save_toml_config(config_path, &config, "ui.timezone.update")?;
    audit_cli(
        config_path,
        "ui.timezone.update",
        AuditResult::Ok,
        json!({"timezone": config.ui.timezone}),
    );
    println!("CLI 展示时区已保存为 {}。", config.ui.timezone);
    println!("此项只影响 CLI 显示，不改变系统时区。");
    print_config_saved_hint(config_path, "ui.timezone.update");
    Ok(MenuOutcome::Done)
}

fn show_set_system_timezone_command() {
    println!("====================================");
    println!("修改系统时区命令（建议，不会自动执行）");
    println!("====================================");
    println!("查看可用时区：");
    println!("  timedatectl list-timezones | grep -i Shanghai");
    println!("设置系统时区（需要 root）：");
    println!("  sudo timedatectl set-timezone Asia/Shanghai");
    println!();
    println!("注意：");
    println!("- 修改系统时区会改变本地日志显示，不影响 audit / last-good JSON 内部 UTC RFC3339。");
    println!("- 本工具不会自动执行 timedatectl set-timezone。");
}

fn try_enable_system_ntp_interactive() -> io::Result<MenuOutcome> {
    println!("====================================");
    println!("尝试启用系统 NTP");
    println!("====================================");
    println!("这会调用 timedatectl set-ntp true（需要 root）。");
    println!("- 不会 apt-get install 任何东西");
    println!("- 不会自动修改系统时区");
    println!("- timedatectl 不存在时仅打印提示，不报错");
    let confirm = prompt("启用系统 NTP？[y/N]（0/q 取消）: ")?;
    if !matches!(confirm.as_str(), "y" | "Y" | "yes" | "YES") {
        return Ok(MenuOutcome::Cancelled);
    }
    match Command::new("timedatectl")
        .arg("set-ntp")
        .arg("true")
        .output()
    {
        Ok(out) if out.status.success() => {
            println!("已尝试启用系统 NTP。请稍后再次查看 1) 状态以确认 synchronized=yes。");
        }
        Ok(out) => {
            println!(
                "执行 timedatectl set-ntp true 返回非零退出码：{}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            println!("常见原因：未以 root 运行；或当前系统不使用 systemd-timesyncd。");
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("未检测到 timedatectl，无法启用 NTP。");
            println!("请使用你的发行版自带的 NTP 工具，本项目不会自动安装任何依赖。");
        }
        Err(e) => {
            println!("调用 timedatectl set-ntp true 失败：{e}");
        }
    }
    Ok(MenuOutcome::Done)
}

/// 从 `timedatectl status` 输出中按"前缀 key"匹配并取冒号后的值。
/// 大小写敏感、保留原始 trim 后的值；找不到时返回 None。
pub(crate) fn parse_timedatectl_field(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(key) {
            let rest = rest.trim_start_matches(':').trim();
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

fn print_advanced_network_status(config: &TomlConfig) {
    let snat = &config.snat;
    let mss = &config.mss_clamp;
    println!("====================================");
    println!("SNAT / MSS clamp 状态");
    println!("====================================");
    println!("SNAT 模式：{}", snat.mode);
    let ip = if snat.fixed_source_ip.trim().is_empty() {
        "未设置".to_string()
    } else {
        snat.fixed_source_ip.clone()
    };
    println!("fixed_source_ip：{ip}");
    println!("MSS clamp：{}", enabled_label(mss.enabled));
    println!("MSS size：{}", mss.size);
    println!("全局转发：{}", enabled_label(config.global.enabled));
    if !config.global.enabled {
        println!("当前不会生成转发规则。规则配置仍保留。");
    }
    println!();
    for line in format_combined_policy_status(config) {
        println!("{line}");
    }
}

fn global_forwarding_menu(config_path: &str) -> Result<(), io::Error> {
    loop {
        let config = load_toml_config(config_path)?;
        println!("====================================");
        println!("全局转发开关");
        println!("====================================");
        println!("当前状态：{}", enabled_label(config.global.enabled));
        println!("规则数量：{}", config.rules.len());
        println!("提示：关闭后不会删除配置，只是不生成/应用转发规则。");
        println!("提示：只影响本项目管理的转发规则，不影响 SSH 和系统其他 nft 规则。");
        println!(
            r#"1) 开启全局转发
2) 关闭全局转发
0) 返回
===================================="#
        );
        let choice = prompt("请选择操作: ")?;
        let outcome = match choice.trim() {
            "1" => update_global_forwarding_interactive(config_path, true)?,
            "2" => update_global_forwarding_interactive(config_path, false)?,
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

fn update_global_forwarding_interactive(
    config_path: &str,
    new_enabled: bool,
) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    let old_enabled = config.global.enabled;
    if old_enabled == new_enabled {
        println!(
            "全局转发当前已是 {}。",
            enabled_label(config.global.enabled)
        );
        return Ok(MenuOutcome::Done);
    }
    if new_enabled {
        println!("将恢复根据当前配置生成并应用转发规则。");
        if !confirm("是否继续？[y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
    } else {
        println!("你即将关闭本项目管理的所有转发规则。");
        println!("规则配置会保留，但入口端口将不再转发。");
        if !confirm("是否继续？[y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
    }
    config.global.enabled = new_enabled;
    save_toml_config(config_path, &config, "global.enabled.update")?;
    audit_global_enabled_update(&audit_config_from(config_path), old_enabled, new_enabled);
    println!("全局转发已更新为 {}。", enabled_label(new_enabled));
    print_config_saved_hint(config_path, "global.enabled.update");
    Ok(MenuOutcome::Done)
}

fn audit_global_enabled_update(audit_cfg: &AuditConfig, old_enabled: bool, new_enabled: bool) {
    audit::log_event(
        audit_cfg,
        "global.enabled.update",
        AuditResult::Ok,
        json!({
            "old_enabled": old_enabled,
            "new_enabled": new_enabled,
        }),
    );
}

fn set_snat_mode_interactive(config_path: &str) -> io::Result<MenuOutcome> {
    println!(
        r#"请选择 SNAT 模式：
1) masquerade，默认推荐
2) fixed，固定 SNAT 到指定源 IP（第一版仅 IPv4）
3) off，不生成 SNAT 规则（高级用户）
0) 取消"#
    );
    let Some(mode) = prompt_field("请选择 [0/1/2/3]: ", |value| match value {
        "1" => Ok(SnatMode::Masquerade),
        "2" => Ok(SnatMode::Fixed),
        "3" => Ok(SnatMode::Off),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "请选择 1、2 或 3",
        )),
    })?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    if mode == SnatMode::Off {
        println!(
            "警告：SNAT=off 不会生成 masquerade / snat 规则，必须由用户自行保证回程路由，否则转发可能不通。普通 VPS 推荐 masquerade。"
        );
        if !confirm("仍要切换到 off？[y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
    }
    if mode == SnatMode::Fixed {
        println!("提示：fixed SNAT 第一版仅支持 IPv4；IPv6 / NAT66 规则会回退到 masquerade。");
    }
    let mut config = load_toml_config(config_path)?;
    config.snat.mode = mode;
    if mode == SnatMode::Fixed && config.snat.fixed_source_ip.trim().is_empty() {
        let Some(entry) = prompt_field("请输入 fixed_source_ip，例如 10.100.0.10: ", |ip| {
            validate_fixed_source_ip(ip)?;
            Ok(ip.to_owned())
        })?
        else {
            return Ok(MenuOutcome::Cancelled);
        };
        config.snat.fixed_source_ip = entry;
    }
    config
        .snat
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    save_toml_config(config_path, &config, "snat.mode.update")?;
    audit_cli(
        config_path,
        "snat.update",
        AuditResult::Ok,
        json!({
            "mode": config.snat.mode.to_string(),
            "fixed_source_ip_set": !config.snat.fixed_source_ip.trim().is_empty(),
        }),
    );
    println!("SNAT 模式已设为 {}。", config.snat.mode);
    print_config_saved_hint(config_path, "snat.mode.update");
    Ok(MenuOutcome::Done)
}

fn set_snat_fixed_source_ip_interactive(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    println!(
        "当前 fixed_source_ip：{}",
        if config.snat.fixed_source_ip.trim().is_empty() {
            "未设置"
        } else {
            &config.snat.fixed_source_ip
        }
    );
    let Some(entry) = prompt_field(
        "请输入 fixed_source_ip，例如 10.100.0.10（留空清除）: ",
        |ip| {
            if !ip.is_empty() || config.snat.mode == SnatMode::Fixed {
                validate_fixed_source_ip(ip)?;
            }
            Ok(ip.to_owned())
        },
    )?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    if entry.is_empty()
        && (config.snat.fixed_source_ip.is_empty() || !confirm("确认清除固定 SNAT 源 IP？[y/N]: ")?)
    {
        return Ok(MenuOutcome::Cancelled);
    }
    config.snat.fixed_source_ip = entry;
    save_toml_config(config_path, &config, "snat.fixed_source_ip.update")?;
    audit_cli(
        config_path,
        "snat.update",
        AuditResult::Ok,
        json!({
            "mode": config.snat.mode.to_string(),
            "fixed_source_ip_set": !config.snat.fixed_source_ip.trim().is_empty(),
        }),
    );
    println!(
        "fixed_source_ip 已设为 {}。",
        if config.snat.fixed_source_ip.is_empty() {
            "(空)"
        } else {
            &config.snat.fixed_source_ip
        }
    );
    print_config_saved_hint(config_path, "snat.fixed_source_ip.update");
    Ok(MenuOutcome::Done)
}

pub(crate) fn validate_fixed_source_ip(value: &str) -> Result<(), io::Error> {
    let probe = SnatConfig {
        mode: SnatMode::Fixed,
        fixed_source_ip: value.to_string(),
    };
    probe
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn toggle_mss_clamp_interactive(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    println!(
        "当前 MSS clamp：{}（size={}）",
        enabled_label(config.mss_clamp.enabled),
        config.mss_clamp.size
    );
    if config.mss_clamp.enabled {
        if !confirm("关闭 MSS clamp? [y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
        config.mss_clamp.enabled = false;
    } else {
        println!(
            "提示：MSS clamp 适合多跳 / 隧道 / 私有网络链路 / MTU 异常场景；不懂 MTU/MSS 时不建议随意开启。"
        );
        if !confirm("启用 MSS clamp? [y/N]: ")? {
            return Ok(MenuOutcome::Cancelled);
        }
        config.mss_clamp.enabled = true;
    }
    save_toml_config(config_path, &config, "mss_clamp.toggle")?;
    audit_cli(
        config_path,
        "mss_clamp.update",
        AuditResult::Ok,
        json!({
            "enabled": config.mss_clamp.enabled,
            "size": config.mss_clamp.size,
        }),
    );
    println!(
        "MSS clamp 已{}",
        if config.mss_clamp.enabled {
            "启用"
        } else {
            "禁用"
        }
    );
    print_config_saved_hint(config_path, "mss_clamp.toggle");
    Ok(MenuOutcome::Done)
}

fn set_mss_clamp_size_interactive(config_path: &str) -> io::Result<MenuOutcome> {
    let mut config = load_toml_config(config_path)?;
    println!("当前 MSS size：{}", config.mss_clamp.size);
    let Some(size) = prompt_field(
        &format!("请输入 MSS size，范围 {MSS_CLAMP_MIN}-{MSS_CLAMP_MAX}，推荐 1452: "),
        parse_mss_size,
    )?
    else {
        return Ok(MenuOutcome::Cancelled);
    };
    config.mss_clamp.size = size;
    config
        .mss_clamp
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    save_toml_config(config_path, &config, "mss_clamp.size.update")?;
    audit_cli(
        config_path,
        "mss_clamp.update",
        AuditResult::Ok,
        json!({
            "enabled": config.mss_clamp.enabled,
            "size": size,
        }),
    );
    println!("MSS size 已设为 {size}。");
    print_config_saved_hint(config_path, "mss_clamp.size.update");
    Ok(MenuOutcome::Done)
}

pub(crate) fn parse_mss_size(value: &str) -> Result<u16, io::Error> {
    let trimmed = value.trim();
    let size: u16 = trimmed.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("MSS size 必须是数字: {trimmed}"),
        )
    })?;
    let probe = MssClampConfig {
        enabled: false,
        size,
    };
    probe
        .validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok(size)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
