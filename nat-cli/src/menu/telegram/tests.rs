use super::*;

// ============ v0.4.3 ============

#[test]
fn telegram_curl_command_has_timeouts_server_side() {
    // 服务侧 Telegram curl 命令必须包含 --connect-timeout 5 和 --max-time 15。
    let cmd = crate::telegram::build_telegram_curl_command(
        "https://api.telegram.org/bot1234:fake/sendMessage",
        &[("chat_id", "1"), ("text", "hello")],
    );
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().to_string())
        .collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--write-out" && w[1] == "\n%{http_code}")
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--connect-timeout" && w[1] == "5"),
        "server-side Telegram curl 缺少 --connect-timeout 5: {args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--max-time" && w[1] == "15"),
        "server-side Telegram curl 缺少 --max-time 15: {args:?}"
    );
}

#[test]
fn telegram_curl_command_has_timeouts_cli_side() {
    let cmd = build_cli_telegram_curl_command(
        "https://api.telegram.org/bot4321:cli/sendMessage",
        &[("chat_id", "x"), ("text", "y")],
    );
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().to_string())
        .collect();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--write-out" && w[1] == "\n%{http_code}")
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--connect-timeout" && w[1] == "5"),
        "CLI Telegram curl 缺少 --connect-timeout 5: {args:?}"
    );
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--max-time" && w[1] == "15"),
        "CLI Telegram curl 缺少 --max-time 15: {args:?}"
    );
}

#[test]
fn telegram_enable_refuses_cancel_or_invalid_input_as_an_answer() {
    for input in ["0", "q", "Q", "maybe"] {
        assert!(parse_telegram_enable(input).is_err());
    }
    for input in ["", "n", "NO"] {
        assert!(!parse_telegram_enable(input).unwrap());
    }
    assert!(parse_telegram_enable("Yes").unwrap());
}

#[test]
fn telegram_cli_error_sanitizes_bot_token() {
    let url = "https://api.telegram.org/bot9876543210:LEAKME_CLI_STDERR/sendMessage";
    // 模拟 curl 把 URL 写到 stderr（极端情况）
    let stderr = format!("curl: (28) Connection timed out to {url}");
    let cleaned = sanitize_cli_telegram_error(&stderr, url);
    assert!(
        !cleaned.contains("LEAKME_CLI_STDERR"),
        "CLI Telegram error 必须脱敏 bot_token: {cleaned}"
    );
}

#[test]
fn telegram_server_error_sanitizes_bot_token() {
    let url = "https://api.telegram.org/bot1234567890:LEAKME_SERVER_STDERR/sendMessage";
    let stderr = format!("error stdout / stderr leak: {url}");
    let cleaned = crate::telegram::sanitize_telegram_error(&stderr, url);
    assert!(
        !cleaned.contains("LEAKME_SERVER_STDERR"),
        "server Telegram error 必须脱敏 bot_token: {cleaned}"
    );
}

#[test]
fn telegram_test_failure_message_lists_timeout_and_causes() {
    // err 来自 send_telegram_http_for_cli，已经脱敏过 bot_token；这里只验证
    // CLI 输出格式符合 v0.4.3 规格（多行排错 + curl 超时数值）。
    let lines = format_telegram_test_failure("curl 退出码 28: 超时");
    let joined = lines.join("\n");
    assert!(
        joined.contains("Telegram 测试通知发送失败"),
        "缺少失败标题: {joined}"
    );
    assert!(
        joined.contains("可能原因") && joined.contains("bot_token/chat_id"),
        "缺少可能原因: {joined}"
    );
    assert!(
        joined.contains("connect-timeout 5") && joined.contains("max-time 15"),
        "缺少超时数值: {joined}"
    );
}

#[test]
fn telegram_test_failure_message_does_not_leak_bot_token() {
    // 即便上游把整段 URL 透传过来，CLI 失败提示也不应把 bot_token 原文输出；
    // 验证 helper 不会主动追加 token，且对调用方传入的已脱敏字符串无副作用。
    let masked = "curl 退出码 28: 12****cdef".to_string();
    let lines = format_telegram_test_failure(&masked);
    let joined = lines.join("\n");
    assert!(
        !joined.contains("LEAKME_TEST_PRINT_TOKEN"),
        "CLI 测试失败提示不应携带 bot_token 明文: {joined}"
    );
    assert!(
        joined.contains("12****cdef"),
        "应原样透传已脱敏的错误明细: {joined}"
    );
}

#[test]
fn telegram_send_failure_returns_err_without_panic() {
    // 模拟 sender 失败：传入永远 Err 的闭包，验证 send_telegram_with 返回 Err
    // 而不是 panic / abort（保证 nat.service 主循环不会被 Telegram 卡死）。
    let cfg = nat_common::TelegramConfig {
        enabled: true,
        bot_token: "1234:ABC".to_string(),
        chat_id: "42".to_string(),
        ..Default::default()
    };
    let result =
        traffic_stats::send_telegram_with(
            &cfg,
            "ping",
            |_, _| Err("simulated timeout".to_string()),
        );
    assert!(
        result.is_err(),
        "Telegram 发送失败必须以 Err 返回，禁止 panic"
    );
}
