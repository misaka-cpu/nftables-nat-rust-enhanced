use super::super::tests::{safe_write_dir, sample_single_rule_config};
use super::*;
use std::fs;

#[test]
fn target_ddns_status_reads_legacy_cache_without_writing_or_guessing_counts() {
    let dir = safe_write_dir("ddns-status");
    let mut config = sample_single_rule_config("test.invalid");
    config.last_good.file = dir.join("state.json").to_string_lossy().into_owned();
    let legacy = r#"{"rules":[{"rule_id":"r3","domain":"test.invalid",
            "last_good_ip":"192.0.2.1","last_resolved_at":"2026-05-19T12:00:00Z"}]}"#;
    fs::write(&config.last_good.file, legacy).unwrap();
    let lines = target_ddns_status(&config).join("\n");
    assert!(lines.contains("192.0.2.1（仅旧缓存）"));
    assert!(lines.contains("连续失败: 未记录"));
    assert_eq!(fs::read_to_string(&config.last_good.file).unwrap(), legacy);

    let mut state = LastGoodState::try_load(&config.last_good.file).unwrap();
    let key = last_good::rule_key_for_cell(&config.rules[0]).unwrap();
    state.ddns.insert(
        key,
        last_good::DdnsStatus {
            current_ip: Some("192.0.2.1".into()),
            last_success_at: None,
            consecutive_failures: 2,
        },
    );
    state.save(&config.last_good.file).unwrap();
    let lines = target_ddns_status(&config).join("\n");
    assert!(lines.contains("192.0.2.1（缓存回退）"));
    assert!(lines.contains("连续失败: 2"));
    assert!(lines.contains("2026-05-19"));
    config.last_good.enabled = false;
    assert!(target_ddns_status(&config)[0].contains("last_good 已关闭"));
    fs::remove_dir_all(dir).unwrap();
}
