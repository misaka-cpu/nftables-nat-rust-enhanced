//! BBR 和 Telegram 菜单。服务端推送由 crate::telegram 负责。

use chrono::Local;
use nat_common::audit::{self, AuditResult};
use nat_common::stats as traffic_stats;
use serde_json::json;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use super::{
    audit_cli, confirm, enabled_label, is_cancel, is_menu_refresh_command, load_toml_config,
    print_config_saved_hint, prompt, prompt_field, prompt_index, save_toml_config,
    wait_enter_to_return,
};

pub(super) fn bbr_telegram_menu(config_path: &str) -> Result<(), io::Error> {
    loop {
        println!(
            r#"====================================
BBR / Telegram 状态
====================================
1) 查看 BBR 状态
2) 开启 BBR
3) 关闭 BBR
4) 查看 Telegram 配置状态
5) 配置 Telegram bot_token 和 chat_id
6) 测试 Telegram 通知
7) 启用 / 禁用 Telegram 通知
8) 设置 Telegram 通知间隔
0) 返回主菜单
===================================="#
        );
        let choice = prompt("请选择操作: ")?;
        match choice.trim() {
            "1" => {
                show_bbr_status();
                wait_enter_to_return()?;
            }
            "2" => {
                if enable_bbr_interactive(config_path)? {
                    wait_enter_to_return()?;
                }
            }
            "3" => {
                if disable_bbr_interactive(config_path)? {
                    wait_enter_to_return()?;
                }
            }
            "4" => {
                show_telegram_status(config_path)?;
                wait_enter_to_return()?;
            }
            "5" => {
                if configure_telegram(config_path)? {
                    wait_enter_to_return()?;
                }
            }
            "6" => {
                test_telegram_notification(config_path)?;
                wait_enter_to_return()?;
            }
            "7" => {
                if toggle_telegram(config_path)? {
                    wait_enter_to_return()?;
                }
            }
            "8" => {
                if set_telegram_interval(config_path)? {
                    wait_enter_to_return()?;
                }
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

fn read_proc_value(path: &str) -> String {
    fs::read_to_string(path)
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn show_bbr_status() {
    println!(
        "当前 tcp_congestion_control: {}",
        read_proc_value("/proc/sys/net/ipv4/tcp_congestion_control")
    );
    println!(
        "可用 congestion control: {}",
        read_proc_value("/proc/sys/net/ipv4/tcp_available_congestion_control")
    );
    println!(
        "当前 default_qdisc: {}",
        read_proc_value("/proc/sys/net/core/default_qdisc")
    );
    println!(
        "本项目 BBR 配置文件 /etc/sysctl.d/99-nat-bbr.conf: {}",
        if Path::new("/etc/sysctl.d/99-nat-bbr.conf").exists() {
            "存在"
        } else {
            "不存在"
        }
    );
}

fn run_sysctl_set(key: &str, value: &str) -> Result<(), io::Error> {
    let status = Command::new("sysctl")
        .arg("-w")
        .arg(format!("{key}={value}"))
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("sysctl -w {key}={value} 失败")))
    }
}

fn enable_bbr_interactive(config_path: &str) -> io::Result<bool> {
    if !confirm("开启 BBR？[y/N]: ")? {
        return Ok(false);
    }
    let path = "/etc/sysctl.d/99-nat-bbr.conf";
    if Path::new(path).exists() {
        let backup = format!("{path}.bak-{}", Local::now().format("%Y%m%d-%H%M%S"));
        fs::copy(path, &backup)?;
        println!("已备份旧配置: {backup}");
    }
    fs::write(
        path,
        "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n",
    )?;
    run_sysctl_set("net.core.default_qdisc", "fq")?;
    run_sysctl_set("net.ipv4.tcp_congestion_control", "bbr")?;
    audit_cli(config_path, "bbr.enable", AuditResult::Ok, json!({}));
    println!("BBR 已开启。");
    show_bbr_status();
    Ok(true)
}

fn disable_bbr_interactive(config_path: &str) -> io::Result<bool> {
    if !confirm("关闭 BBR？[y/N]: ")? {
        return Ok(false);
    }
    let path = "/etc/sysctl.d/99-nat-bbr.conf";
    if Path::new(path).exists() {
        let disabled = format!("{path}.disabled");
        fs::rename(path, &disabled)?;
        println!("已禁用本项目 BBR 配置: {disabled}");
    } else {
        println!("未发现本项目 BBR 配置文件，未删除用户其他 sysctl 配置。");
    }
    let available = read_proc_value("/proc/sys/net/ipv4/tcp_available_congestion_control");
    if available.split_whitespace().any(|item| item == "cubic") {
        run_sysctl_set("net.ipv4.tcp_congestion_control", "cubic")?;
    } else if available.split_whitespace().any(|item| item == "reno") {
        run_sysctl_set("net.ipv4.tcp_congestion_control", "reno")?;
    } else {
        println!("warning: 系统未报告支持 cubic 或 reno，未强制切换拥塞控制算法。");
    }
    println!(
        "当前拥塞控制算法: {}",
        read_proc_value("/proc/sys/net/ipv4/tcp_congestion_control")
    );
    audit_cli(config_path, "bbr.disable", AuditResult::Ok, json!({}));
    Ok(true)
}

fn show_telegram_status(config_path: &str) -> Result<(), io::Error> {
    let config = load_toml_config(config_path)?;
    let telegram = config.telegram;
    println!("enabled: {}", telegram.enabled);
    let bot_token_status = if telegram.bot_token.is_empty() {
        "未配置".to_string()
    } else {
        format!(
            "已配置 ({})",
            traffic_stats::mask_bot_token(&telegram.bot_token)
        )
    };
    println!("bot_token: {bot_token_status}");
    println!(
        "chat_id: {}",
        if telegram.chat_id.is_empty() {
            "(未配置)"
        } else {
            &telegram.chat_id
        }
    );
    println!(
        "notify_interval_minutes: {}",
        telegram.notify_interval_minutes
    );
    println!("notify_daily: {}", telegram.notify_daily);
    println!("notify_monthly: {}", telegram.notify_monthly);
    let active = crate::dns_alerts::configured(&telegram);
    println!("目标 DDNS 解析告警：{}", enabled_label(active));
    println!(
        "动态白名单解析告警：{}",
        enabled_label(
            active && config.dynamic_whitelist.enabled && config.dynamic_whitelist.notify_on_change
        )
    );
    println!(
        "连续 {} 次解析失败时告警一次，恢复时通知一次。发送失败后至少等待 {} 分钟再试。",
        crate::dns_alerts::THRESHOLD,
        crate::dns_alerts::RETRY.num_minutes()
    );
    Ok(())
}

fn parse_telegram_enable(raw: &str) -> io::Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(true),
        "" | "n" | "no" => Ok(false),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "请输入 y 或 n")),
    }
}

fn configure_telegram(config_path: &str) -> io::Result<bool> {
    let mut config = load_toml_config(config_path)?;
    let required = |raw: &str| {
        if raw.is_empty() {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bot_token/chat_id 不能为空",
            ))
        } else {
            Ok(raw.to_string())
        }
    };
    let Some(bot_token) = prompt_field("请输入 Telegram bot_token: ", required)? else {
        return Ok(false);
    };
    let Some(chat_id) = prompt_field("请输入 Telegram chat_id: ", required)? else {
        return Ok(false);
    };
    let Some(enable) = prompt_field(
        "是否启用 Telegram 通知？[y/N]（选 N 保留当前状态）: ",
        parse_telegram_enable,
    )?
    else {
        return Ok(false);
    };
    if (!config.telegram.bot_token.is_empty() || !config.telegram.chat_id.is_empty())
        && !confirm("确认覆盖现有 Telegram 配置？[y/N]: ")?
    {
        return Ok(false);
    }
    config.telegram.bot_token = bot_token;
    config.telegram.chat_id = chat_id;
    if enable {
        config.telegram.enabled = true;
    }
    save_toml_config(config_path, &config, "telegram.config.update")?;
    audit_cli(
        config_path,
        "telegram.config.update",
        AuditResult::Ok,
        json!({
            "bot_token": audit::mask_secret_str(&config.telegram.bot_token),
            "chat_id": audit::mask_secret_str(&config.telegram.chat_id),
            "enabled": config.telegram.enabled,
        }),
    );
    println!("Telegram 配置已保存，状态页默认不会明文显示 bot_token。");
    print_config_saved_hint(config_path, "telegram.config.update");
    Ok(true)
}

fn test_telegram_notification(config_path: &str) -> Result<(), io::Error> {
    let config = load_toml_config(config_path)?;
    if config.telegram.bot_token.is_empty() || config.telegram.chat_id.is_empty() {
        println!("请先配置 Telegram bot_token 和 chat_id。");
        return Ok(());
    }
    let result = traffic_stats::send_telegram_with(
        &config.telegram,
        "nftables-nat-rust-enhanced Telegram 测试通知",
        send_telegram_http_for_cli,
    );
    match result {
        Ok(()) => println!("Telegram 测试通知发送成功"),
        Err(e) => print_telegram_test_failure(&e),
    }
    Ok(())
}

/// v0.4.3：CLI 测试 Telegram 通知失败时给出结构化排错提示。
/// 错误明细已由 `send_telegram_http_for_cli` 调用 `sanitize_cli_telegram_error`
/// 兜底脱敏 bot_token，这里只负责追加多行排错信息。
fn print_telegram_test_failure(err: &str) {
    for line in format_telegram_test_failure(err) {
        println!("{line}");
    }
}

fn format_telegram_test_failure(err: &str) -> Vec<String> {
    vec![
        "Telegram 测试通知发送失败：".to_string(),
        format!("- 错误明细：{err}"),
        "- 可能原因：网络不可达、DNS 失败、Telegram API 超时、bot_token/chat_id 错误".to_string(),
        "- curl 超时设置：connect-timeout 5 秒，max-time 15 秒".to_string(),
    ]
}

fn send_telegram_http_for_cli(url: &str, params: &[(&str, &str)]) -> Result<(), String> {
    let mut command = build_cli_telegram_curl_command(url, params);
    let output = command
        .output()
        .map_err(|e| format!("执行 curl 失败: {e}"))?;
    if output.status.success() {
        crate::telegram::check_telegram_response(&output.stdout)
    } else {
        let status = output
            .status
            .code()
            .map(|code| code.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        Err(format!(
            "curl 退出码 {status}: {}",
            sanitize_cli_telegram_error(&stderr, url)
        ))
    }
}

/// v0.4.3：所有 CLI 触发的 Telegram HTTPS 调用都强制带连接超时和总超时，
/// 防止 Telegram API 卡死阻塞 CLI 子页面。
fn build_cli_telegram_curl_command(url: &str, params: &[(&str, &str)]) -> Command {
    let mut command = Command::new("curl");
    command
        .arg("-sS")
        .arg("--write-out")
        .arg("\n%{http_code}")
        .arg("--connect-timeout")
        .arg(CLI_TELEGRAM_CURL_CONNECT_TIMEOUT_SECS)
        .arg("--max-time")
        .arg(CLI_TELEGRAM_CURL_MAX_TIME_SECS)
        .arg("-X")
        .arg("POST")
        .arg(url);
    for (key, value) in params {
        command
            .arg("--data-urlencode")
            .arg(format!("{key}={value}"));
    }
    command
}

const CLI_TELEGRAM_CURL_CONNECT_TIMEOUT_SECS: &str = "5";
const CLI_TELEGRAM_CURL_MAX_TIME_SECS: &str = "15";

/// 与 server 端 sanitize_telegram_error 同样的脱敏逻辑，避免 stderr 把 bot_token
/// 透传给 CLI 用户。
fn sanitize_cli_telegram_error(stderr: &str, url: &str) -> String {
    let mut out = stderr.to_string();
    if let Some(start) = url.find("/bot")
        && let Some(rest) = url.get(start + 4..)
    {
        let token: String = rest.chars().take_while(|c| *c != '/').collect();
        if !token.is_empty() {
            let masked = traffic_stats::mask_bot_token(&token);
            out = out.replace(&token, &masked);
        }
    }
    out
}

fn toggle_telegram(config_path: &str) -> Result<bool, io::Error> {
    let mut config = load_toml_config(config_path)?;
    println!(
        "当前 Telegram 通知状态: {}",
        if config.telegram.enabled {
            "启用"
        } else {
            "禁用"
        }
    );
    println!("1) 启用 Telegram 通知");
    println!("2) 禁用 Telegram 通知");
    println!("0) 返回");
    let Some(index) = prompt_index("请选择操作: ", 2)? else {
        return Ok(false);
    };
    config.telegram.enabled = index == 0;
    save_toml_config(config_path, &config, "telegram.toggle")?;
    println!(
        "Telegram 通知已{}。",
        if config.telegram.enabled {
            "启用"
        } else {
            "禁用"
        }
    );
    print_config_saved_hint(config_path, "telegram.toggle");
    Ok(true)
}

fn set_telegram_interval(config_path: &str) -> io::Result<bool> {
    let mut config = load_toml_config(config_path)?;
    println!(
        "当前 Telegram 通知间隔: {} 分钟",
        config.telegram.notify_interval_minutes
    );
    let Some(minutes) = prompt_field(
        "请输入新的通知间隔，单位分钟，最小 1，默认建议 60: ",
        |raw| {
            raw.parse::<u64>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "通知间隔必须是正整数"))
        },
    )?
    else {
        return Ok(false);
    };
    config.telegram.notify_interval_minutes = minutes;
    save_toml_config(config_path, &config, "telegram.interval.update")?;
    println!("Telegram 通知间隔已保存为 {minutes} 分钟。");
    print_config_saved_hint(config_path, "telegram.interval.update");
    Ok(true)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
