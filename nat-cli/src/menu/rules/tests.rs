use super::super::security::validate_access_entry;
use super::super::tests::safe_write_dir;
use super::super::{parse_index, prompt_checked, reason_affects_nft, safe_write_config_to};
use super::*;
use nat_common::quota;
use nat_common::stats::StatsState;
use nat_common::{StatsConfig, stats as traffic_stats};

#[test]
fn adds_single_rule_to_toml_config() {
    let mut config = TomlConfig {
        source_revision: 0,
        global: Default::default(),
        rules: Vec::new(),
        dns: Default::default(),
        ddns: Default::default(),
        stats: StatsConfig::default(),
        telegram: Default::default(),
        access_control: Default::default(),
        dynamic_whitelist: Default::default(),
        geoip: Default::default(),
        egress_control: Default::default(),
        snat: Default::default(),
        mss_clamp: Default::default(),
        last_good: Default::default(),
        audit: Default::default(),
        quota: Default::default(),
        ui: Default::default(),
    };
    add_single_rule(
        &mut config,
        30080,
        80,
        "example.com".to_string(),
        Protocol::Tcp,
        IpVersion::V4,
        RuleExtras {
            snat_ip: None,
            comment: Some("user-comment".to_string()),
        },
    )
    .unwrap();
    assert_eq!(config.rules.len(), 1);
    assert!(matches!(config.rules[0], NftCell::Single { .. }));
}

#[test]
fn add_single_rule_persists_snat_ip() {
    let mut config = TomlConfig::default();
    add_single_rule(
        &mut config,
        30080,
        80,
        "example.com".to_string(),
        Protocol::Tcp,
        IpVersion::V4,
        RuleExtras {
            snat_ip: Some("198.51.100.20".to_string()),
            comment: Some("user-comment".to_string()),
        },
    )
    .unwrap();
    match &config.rules[0] {
        NftCell::Single { snat_ip, .. } => {
            assert_eq!(snat_ip.as_deref(), Some("198.51.100.20"));
        }
        other => panic!("expected single rule, got {other:?}"),
    }
    let serialized = config.to_toml_string().unwrap();
    assert!(serialized.contains("snat_ip = \"198.51.100.20\""));
}

#[test]
fn adds_range_rule_to_toml_config() {
    let mut config = TomlConfig {
        source_revision: 0,
        global: Default::default(),
        rules: Vec::new(),
        dns: Default::default(),
        ddns: Default::default(),
        stats: StatsConfig::default(),
        telegram: Default::default(),
        access_control: Default::default(),
        dynamic_whitelist: Default::default(),
        geoip: Default::default(),
        egress_control: Default::default(),
        snat: Default::default(),
        mss_clamp: Default::default(),
        last_good: Default::default(),
        audit: Default::default(),
        quota: Default::default(),
        ui: Default::default(),
    };
    add_range_rule(
        &mut config,
        30000,
        30010,
        "1.2.3.4".to_string(),
        Protocol::Tcp,
        IpVersion::V4,
        RuleExtras {
            snat_ip: None,
            comment: Some("range-test".to_string()),
        },
    )
    .unwrap();
    assert_eq!(config.rules.len(), 1);
    assert!(matches!(config.rules[0], NftCell::Range { .. }));
}

#[test]
fn add_rule_rejects_overlapping_ports_without_appending() {
    let mut config = config_with_rules(vec![edit_test_single_rule(
        40123,
        80,
        "192.0.2.1",
        Protocol::Tcp,
    )]);
    let add = |cfg: &mut TomlConfig, protocol, family| {
        add_single_rule(
            cfg,
            40123,
            81,
            "other.example".into(),
            protocol,
            family,
            RuleExtras::default(),
        )
    };
    assert!(
        add(&mut config, Protocol::Tcp, IpVersion::V4)
            .unwrap_err()
            .contains("已有规则 1")
    );
    assert!(
        add_range_rule(
            &mut config,
            40122,
            40124,
            "other.example".into(),
            Protocol::All,
            IpVersion::All,
            RuleExtras::default(),
        )
        .is_err()
    );
    assert_eq!(config.rules.len(), 1);
    add(&mut config, Protocol::Udp, IpVersion::V4).unwrap();
    add(&mut config, Protocol::Tcp, IpVersion::V6).unwrap();
    config.rules[0].set_enabled(false);
    add(&mut config, Protocol::Tcp, IpVersion::V4).unwrap();
}

#[test]
fn add_rule_and_edit_reject_mismatched_ip_version() {
    let mut cfg = TomlConfig::default();
    assert!(
        add_single_rule(
            &mut cfg,
            8000,
            80,
            "2001:db8::2".into(),
            Protocol::Tcp,
            IpVersion::V4,
            RuleExtras::default(),
        )
        .is_err()
    );
    assert!(
        add_range_rule(
            &mut cfg,
            8000,
            8001,
            "192.0.2.9".into(),
            Protocol::Tcp,
            IpVersion::V6,
            RuleExtras::default(),
        )
        .is_err()
    );
    assert!(cfg.rules.is_empty());
    let old = edit_test_single_rule(8000, 80, "old.example", Protocol::Tcp);
    let patch = RuleEditPatch {
        target: Some("2001:db8::2".into()),
        ..Default::default()
    };
    assert!(build_edited_rule(&old, &patch).is_err());
}

fn sample_port_conflict(port: u16) -> PortConflict {
    PortConflict {
        protocol: "tcp".to_string(),
        state: "LISTEN".to_string(),
        local_addr: format!("0.0.0.0:{port}"),
        port,
        process: "nginx".to_string(),
    }
}

fn edit_test_single_rule(sport: u16, dport: u16, target: &str, protocol: Protocol) -> NftCell {
    NftCell::Single {
        enabled: true,
        sport,
        dport,
        domain: target.to_string(),
        protocol,
        ip_version: IpVersion::V4,
        snat_ip: None,
        comment: Some("demo".to_string()),
        quota_enabled: false,
        quota_bytes: 0,
        quota_period: nat_common::QuotaPeriod::default(),
        quota_action: nat_common::QuotaAction::default(),
    }
}

fn edit_test_range_rule(start: u16, end: u16, protocol: Protocol) -> NftCell {
    NftCell::Range {
        enabled: true,
        port_start: start,
        port_end: end,
        domain: "range.example.com".to_string(),
        protocol,
        ip_version: IpVersion::V4,
        snat_ip: None,
        comment: Some("range".to_string()),
        quota_enabled: false,
        quota_bytes: 0,
        quota_period: nat_common::QuotaPeriod::default(),
        quota_action: nat_common::QuotaAction::default(),
    }
}

fn config_with_rules(rules: Vec<NftCell>) -> TomlConfig {
    let mut config = TomlConfig::from_toml_str("rules = []").unwrap();
    config.rules = rules;
    config
}

#[test]
fn port_conflict_single_unoccupied_passes_with_mock_ss() {
    let output = r#"
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*     users:(("sshd",pid=100,fd=3))
"#;
    let check = check_listening_port_conflicts_with(30080, 30080, || {
        Ok(PortConflictCommandOutput {
            success: true,
            stdout: output.to_string(),
            stderr: String::new(),
        })
    });
    assert_eq!(check, PortConflictCheck::Clear);
}

#[test]
fn port_conflict_single_occupied_prompts_and_default_rejects() {
    let output = r#"
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:30080      0.0.0.0:*     users:(("nginx",pid=101,fd=3))
udp   UNCONN 0      0      0.0.0.0:30080      0.0.0.0:*     users:(("dnsmasq",pid=102,fd=4))
"#;
    let check = check_listening_port_conflicts_with(30080, 30080, || {
        Ok(PortConflictCommandOutput {
            success: true,
            stdout: output.to_string(),
            stderr: String::new(),
        })
    });
    let PortConflictCheck::Conflicts(conflicts) = check else {
        panic!("expected conflicts");
    };
    assert_eq!(conflicts.len(), 2);
    let warning = port_conflict_warning_lines(30080, 30080, &conflicts).join("\n");
    assert!(warning.contains("入口端口 30080"));
    assert!(warning.contains("tcp LISTEN 0.0.0.0:30080 process=nginx"));
    assert!(warning.contains("udp UNCONN 0.0.0.0:30080 process=dnsmasq"));
    assert_eq!(
        port_conflict_action_from_answer(conflicts, ""),
        PortConflictAction::Cancel
    );
}

#[test]
fn port_conflict_override_allows_rule_and_writes_audit() {
    let conflicts = vec![sample_port_conflict(30080)];
    let action = port_conflict_action_from_answer(conflicts.clone(), "y");
    let mut config = TomlConfig::default();
    match action {
        PortConflictAction::Proceed {
            override_conflicts, ..
        } => {
            add_single_rule(
                &mut config,
                30080,
                80,
                "example.com".to_string(),
                Protocol::Tcp,
                IpVersion::V4,
                RuleExtras::default(),
            )
            .unwrap();
            assert_eq!(override_conflicts, conflicts);
        }
        PortConflictAction::Cancel => panic!("expected override"),
    }
    assert_eq!(config.rules.len(), 1);

    let dir = std::env::temp_dir().join(format!(
        "nat-port-conflict-audit-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("audit.log");
    let toml_path = dir.join("nat.toml");
    std::fs::write(
        &toml_path,
        format!(
            r#"
[audit]
enabled = true
file = "{}"
"#,
            audit_path.display()
        ),
    )
    .unwrap();
    audit_port_conflict_override(
        toml_path.to_str().unwrap(),
        30080,
        30080,
        Protocol::Tcp,
        &conflicts,
    );
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit.contains("port_conflict.override"));
    assert!(audit.contains("\"conflict_count\":1"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn port_conflict_reject_keeps_config_unchanged() {
    let conflicts = vec![sample_port_conflict(30080)];
    let action = port_conflict_action_from_answer(conflicts, "n");
    let mut config = TomlConfig::default();
    if let PortConflictAction::Proceed { .. } = action {
        add_single_rule(
            &mut config,
            30080,
            80,
            "example.com".to_string(),
            Protocol::Tcp,
            IpVersion::V4,
            RuleExtras::default(),
        )
        .unwrap();
    }
    assert!(config.rules.is_empty());
}

#[test]
fn port_conflict_ss_missing_warns_without_blocking() {
    let check = check_listening_port_conflicts_with(30080, 30080, || {
        Err(io::Error::new(io::ErrorKind::NotFound, "ss"))
    });
    let PortConflictCheck::Unavailable(reason) = check else {
        panic!("expected unavailable");
    };
    assert!(reason.contains("未找到 ss 命令"));
    assert!(reason.contains("将继续操作"));
}

#[test]
fn port_range_conflict_summary_shows_first_ten() {
    let conflicts: Vec<PortConflict> = (30000..30012).map(sample_port_conflict).collect();
    let lines = port_conflict_warning_lines(30000, 30020, &conflicts).join("\n");
    assert!(lines.contains("入口端口段 30000-30020"));
    assert!(lines.contains("0.0.0.0:30009"));
    assert!(!lines.contains("0.0.0.0:30010 process=nginx"));
    assert!(lines.contains("还有 2 个监听项未显示"));
}

#[test]
fn parses_port_range_conflicts_from_mock_ss_tcp_and_udp() {
    let output = r#"
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:30001      0.0.0.0:*     users:(("nginx",pid=101,fd=3))
udp   UNCONN 0      0      [::]:30002         [::]:*        users:(("dnsmasq",pid=102,fd=4))
tcp   LISTEN 0      128    127.0.0.1:40000    0.0.0.0:*     users:(("other",pid=103,fd=5))
"#;
    let conflicts = parse_ss_listening_conflicts(output, 30000, 30010);
    assert_eq!(conflicts.len(), 2);
    assert_eq!(conflicts[0].port, 30001);
    assert_eq!(conflicts[1].port, 30002);
    assert_eq!(conflicts[1].protocol, "udp");
}

#[test]
fn edit_rule_updates_single_sport_success() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    let edited = build_edited_rule(
        &old,
        &RuleEditPatch {
            sport: Some(PortRangeSpec::single(30081)),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rule_edit_snapshot(&edited).sport, "30081");
    assert_eq!(changed_fields(&old, &edited), vec!["sport"]);
}

#[test]
fn edit_rule_updates_target_success() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    let edited = build_edited_rule(
        &old,
        &RuleEditPatch {
            target: Some("1.2.3.4".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rule_edit_snapshot(&edited).target, "1.2.3.4");
    assert_eq!(changed_fields(&old, &edited), vec!["target"]);
}

#[test]
fn edit_rule_updates_dport_success() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    let edited = build_edited_rule(
        &old,
        &RuleEditPatch {
            dport: Some(443),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rule_edit_snapshot(&edited).dport, "443");
    assert_eq!(changed_fields(&old, &edited), vec!["dport"]);
}

#[test]
fn edit_rule_updates_protocol_success() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    let edited = build_edited_rule(
        &old,
        &RuleEditPatch {
            protocol: Some(Protocol::Udp),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rule_edit_snapshot(&edited).protocol, "udp");
    assert_eq!(changed_fields(&old, &edited), vec!["protocol"]);
}

#[test]
fn edit_rule_updates_enabled_success() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    let edited = build_edited_rule(
        &old,
        &RuleEditPatch {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!rule_edit_snapshot(&edited).enabled);
    assert_eq!(changed_fields(&old, &edited), vec!["enabled"]);
}

#[test]
fn edit_rule_updates_comment_success() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    let edited = build_edited_rule(
        &old,
        &RuleEditPatch {
            comment: Some(Some("new note".to_string())),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        rule_edit_snapshot(&edited).comment.as_deref(),
        Some("new note")
    );
    assert_eq!(changed_fields(&old, &edited), vec!["comment"]);
}

#[test]
fn edit_rule_noop_has_no_changed_fields() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    assert!(RuleEditPatch::default().is_empty());
    assert!(changed_fields(&old, &old).is_empty());
}

#[test]
fn edit_rule_cancel_confirmation_means_do_not_save() {
    assert_eq!(
        rule_edit_confirmation_from_answer(""),
        RuleEditConfirmation::Cancel
    );
    assert_eq!(
        rule_edit_confirmation_from_answer("n"),
        RuleEditConfirmation::Cancel
    );
    assert_eq!(
        rule_edit_confirmation_from_answer("y"),
        RuleEditConfirmation::Save
    );
}

#[test]
fn edit_rule_safe_write_uses_rule_edit_reason_and_backup() {
    let dir = safe_write_dir("rule-edit-safe-write");
    let backup_dir = dir.join("backup");
    let audit_file = dir.join("audit.log");
    let target = dir.join("nat.toml");
    std::fs::write(&target, "rules = []\n").unwrap();
    let audit_cfg = nat_common::AuditConfig {
        enabled: true,
        file: audit_file.to_string_lossy().to_string(),
        ..Default::default()
    };

    let backup = safe_write_config_to(
        &backup_dir,
        &audit_cfg,
        target.to_str().unwrap(),
        nat_common::stable_script_hash("rules = []\n"),
        "rules = []\n\n[global]\nenabled = false\n",
        "rule.edit",
    )
    .unwrap();

    assert!(backup.is_file(), "rule.edit must create a config backup");
    let audit = std::fs::read_to_string(&audit_file).unwrap();
    assert!(audit.contains("\"action\":\"config.write.success\""));
    assert!(audit.contains("\"reason\":\"rule.edit\""));
    assert!(!audit.contains("backup_skipped"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn edit_rule_audit_detail_includes_changed_fields_only() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    let edited = build_edited_rule(
        &old,
        &RuleEditPatch {
            target: Some("new.example.com".to_string()),
            protocol: Some(Protocol::Udp),
            ..Default::default()
        },
    )
    .unwrap();
    let detail = rule_edit_audit_detail(0, &old, &edited).to_string();
    assert!(detail.contains("\"rule_index\":0"));
    assert!(detail.contains("\"changed_fields\":[\"target\",\"protocol\"]"));
    assert!(detail.contains("\"old_target\":\"example.com\""));
    assert!(detail.contains("\"new_target\":\"new.example.com\""));
    assert!(detail.contains("\"old_protocol\":\"tcp\""));
    assert!(detail.contains("\"new_protocol\":\"udp\""));
    assert!(!detail.contains("bot_token"));
}

#[test]
fn edit_rule_port_change_requires_local_port_conflict_check() {
    let old = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    let port_changed = build_edited_rule(
        &old,
        &RuleEditPatch {
            sport: Some(PortRangeSpec::single(30081)),
            ..Default::default()
        },
    )
    .unwrap();
    let target_changed = build_edited_rule(
        &old,
        &RuleEditPatch {
            target: Some("new.example.com".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rule_edit_requires_port_conflict_check(&old, &port_changed));
    assert!(!rule_edit_requires_port_conflict_check(
        &old,
        &target_changed
    ));
}

#[test]
fn edit_rule_rejects_conflict_with_other_rule() {
    let first = edit_test_single_rule(30080, 80, "a.example.com", Protocol::Tcp);
    let second = edit_test_single_rule(30081, 81, "b.example.com", Protocol::Tcp);
    let config = config_with_rules(vec![first.clone(), second]);
    let edited = build_edited_rule(
        &first,
        &RuleEditPatch {
            sport: Some(PortRangeSpec::single(30081)),
            ..Default::default()
        },
    )
    .unwrap();
    let err = validate_rule_edit_conflicts(&config, 0, &edited).unwrap_err();
    assert!(err.contains("已有规则 2"));
}

#[test]
fn edit_rule_conflict_detection_excludes_self() {
    let rule = edit_test_single_rule(30080, 80, "a.example.com", Protocol::Tcp);
    let config = config_with_rules(vec![rule.clone()]);
    validate_rule_edit_conflicts(&config, 0, &rule).unwrap();
}

#[test]
fn edit_rule_detects_port_range_overlap() {
    let first = edit_test_range_rule(30000, 30010, Protocol::Tcp);
    let second = edit_test_range_rule(30020, 30030, Protocol::Tcp);
    let config = config_with_rules(vec![first, second.clone()]);
    let edited = build_edited_rule(
        &second,
        &RuleEditPatch {
            sport: Some(PortRangeSpec {
                start: 30005,
                end: 30012,
            }),
            ..Default::default()
        },
    )
    .unwrap();
    let conflicts = find_rule_edit_conflicts(&config, 1, &edited);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].other_index, 0);
}

#[test]
fn edit_rule_detects_protocol_all_overlap_with_tcp_udp() {
    let tcp = edit_test_single_rule(30080, 80, "a.example.com", Protocol::Tcp);
    let udp = edit_test_single_rule(30081, 81, "b.example.com", Protocol::Udp);
    let config = config_with_rules(vec![tcp.clone(), udp.clone()]);
    let edited_all = build_edited_rule(
        &udp,
        &RuleEditPatch {
            sport: Some(PortRangeSpec::single(30080)),
            protocol: Some(Protocol::All),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(find_rule_edit_conflicts(&config, 1, &edited_all).len(), 1);

    let edited_udp = build_edited_rule(
        &udp,
        &RuleEditPatch {
            sport: Some(PortRangeSpec::single(30080)),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(find_rule_edit_conflicts(&config, 1, &edited_udp).is_empty());
}

#[test]
fn edit_rule_global_disabled_message_allows_saved_config() {
    let mut config = config_with_rules(vec![edit_test_single_rule(
        30080,
        80,
        "example.com",
        Protocol::Tcp,
    )]);
    config.global.enabled = false;
    let lines = rule_edit_post_save_messages(&config, 0).join("\n");
    assert!(lines.contains("全局转发当前关闭"));
}

#[test]
fn edit_rule_disabled_message_mentions_no_nft_generation() {
    let mut rule = edit_test_single_rule(30080, 80, "example.com", Protocol::Tcp);
    rule.set_enabled(false);
    let config = config_with_rules(vec![rule]);
    let lines = rule_edit_post_save_messages(&config, 0).join("\n");
    assert!(lines.contains("该规则当前 disabled"));
    assert!(lines.contains("不会生成 nft 规则"));
}

#[test]
fn edit_rule_target_change_prunes_stale_last_good_cache() {
    use nat_common::last_good::LastGoodRule;

    let dir = safe_write_dir("rule-edit-last-good-prune");
    let config_path = dir.join("nat.toml");
    let last_good_path = dir.join("last-good-state.json");
    let audit_path = dir.join("audit.log");
    let mut config = config_with_rules(vec![edit_test_single_rule(
        30080,
        80,
        "old.example.com",
        Protocol::Tcp,
    )]);
    config.last_good.file = last_good_path.to_string_lossy().to_string();
    config.audit = nat_common::AuditConfig {
        enabled: true,
        file: audit_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    let old_identity = last_good::identities_from_rules(&config.rules)
        .pop()
        .unwrap();
    let state = LastGoodState {
        last_success_at: None,
        rules: vec![LastGoodRule {
            rule_id: "r0".to_string(),
            rule_key: Some(old_identity.rule_key),
            comment: None,
            domain: "old.example.com".to_string(),
            last_good_ip: "10.0.0.1".to_string(),
            last_resolved_at: chrono::Utc::now(),
            egress_allowed: true,
            last_apply_status: "ok".to_string(),
        }],
        last_good_nft_hash: None,
        ..Default::default()
    };
    state.save(last_good_path.to_str().unwrap()).unwrap();

    let edited = build_edited_rule(
        &config.rules[0],
        &RuleEditPatch {
            target: Some("new.example.com".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    apply_rule_edit_to_config(&mut config, 0, edited).unwrap();
    std::fs::write(&config_path, config.to_toml_string().unwrap()).unwrap();
    prune_last_good_cache_after_rule_edit(config_path.to_str().unwrap(), &config);

    let pruned = LastGoodState::load(last_good_path.to_str().unwrap());
    assert!(pruned.rules.is_empty());
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit.contains("\"trigger\":\"rule.edit\""));
    assert!(audit.contains("\"removed\":1"));
}

#[test]
fn edit_rule_preserves_quota_fields_and_updates_stats_label_alignment() {
    let mut disabled = edit_test_single_rule(30079, 79, "disabled.example.com", Protocol::Tcp);
    disabled.set_enabled(false);
    let mut quota_rule = edit_test_single_rule(30080, 80, "old.example.com", Protocol::Tcp);
    if let NftCell::Single {
        quota_enabled,
        quota_bytes,
        ..
    } = &mut quota_rule
    {
        *quota_enabled = true;
        *quota_bytes = 1024;
    }
    let mut config = config_with_rules(vec![disabled, quota_rule.clone()]);
    let edited = build_edited_rule(
        &quota_rule,
        &RuleEditPatch {
            sport: Some(PortRangeSpec::single(30090)),
            comment: Some(Some("edited".to_string())),
            ..Default::default()
        },
    )
    .unwrap();
    apply_rule_edit_to_config(&mut config, 1, edited).unwrap();

    assert!(config.rules[1].quota_enabled());
    assert_eq!(config.rules[1].quota_bytes(), 1024);
    let labels = traffic_stats::rule_labels_from_config(&config);
    assert!(labels.get("r0").unwrap().contains("30090"));
    assert!(labels.get("r0").unwrap().contains("edited"));

    let mut stats = StatsState::default();
    stats.per_rule_monthly_bytes.insert("r0".to_string(), 512);
    let usages = quota::compute_usages(&config.rules, &stats, chrono::Utc::now());
    assert_eq!(usages.len(), 1);
    assert_eq!(usages[0].rule_id, "r0");
    assert_eq!(usages[0].original_index, 1);
}

#[test]
fn edit_rule_eof_prompt_result_cancels_without_panic() {
    let result = prompt_result_to_rule_edit_input(Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "stdin EOF",
    )))
    .unwrap();
    assert!(result.is_none());
}

#[test]
fn edit_rule_validates_target_address() {
    assert_eq!(
        validate_target_address("  localhost ").unwrap(),
        "localhost"
    );
    assert!(validate_target_address("2001:db8::1").is_ok());
    assert!(validate_target_address("https://example.com").is_err());
    assert!(validate_target_address("bad host").is_err());
}

#[test]
fn rule_edit_reason_is_nft_affecting() {
    assert!(reason_affects_nft("rule.edit"));
}

#[test]
fn deletes_rule_by_index() {
    let mut config = TomlConfig::from_toml_str(
        r#"
[[rules]]
type = "single"
sport = 30080
dport = 80
domain = "example.com"
"#,
    )
    .unwrap();
    let removed = delete_rule(&mut config, 0).unwrap();
    assert!(matches!(removed, NftCell::Single { .. }));
    assert!(config.rules.is_empty());
    assert!(delete_rule(&mut config, 0).is_err());
}

#[test]
fn rule_delete_prunes_last_good_cache_and_writes_audit() {
    use nat_common::last_good::LastGoodRule;

    let dir = safe_write_dir("rule-delete-last-good-prune");
    let config_path = dir.join("nat.toml");
    let last_good_path = dir.join("last-good-state.json");
    let audit_path = dir.join("audit.log");
    let mut config = TomlConfig::from_toml_str(
        r#"
[[rules]]
type = "single"
sport = 30080
dport = 80
domain = "a.example.com"
protocol = "tcp"
ip_version = "ipv4"

[[rules]]
type = "single"
sport = 30081
dport = 81
domain = "b.example.com"
protocol = "tcp"
ip_version = "ipv4"

[[rules]]
type = "single"
sport = 30082
dport = 82
domain = "c.example.com"
protocol = "tcp"
ip_version = "ipv4"
"#,
    )
    .unwrap();
    config.last_good.file = last_good_path.to_string_lossy().to_string();
    config.audit = nat_common::AuditConfig {
        enabled: true,
        file: audit_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    let before = last_good::identities_from_rules(&config.rules);
    let state = LastGoodState {
        last_success_at: None,
        rules: vec![
            LastGoodRule {
                rule_id: "r0".to_string(),
                rule_key: Some(before[0].rule_key.clone()),
                comment: None,
                domain: "a.example.com".to_string(),
                last_good_ip: "10.0.0.1".to_string(),
                last_resolved_at: chrono::Utc::now(),
                egress_allowed: true,
                last_apply_status: "ok".to_string(),
            },
            LastGoodRule {
                rule_id: "r1".to_string(),
                rule_key: Some(before[1].rule_key.clone()),
                comment: None,
                domain: "b.example.com".to_string(),
                last_good_ip: "10.0.0.2".to_string(),
                last_resolved_at: chrono::Utc::now(),
                egress_allowed: true,
                last_apply_status: "ok".to_string(),
            },
            LastGoodRule {
                rule_id: "r2".to_string(),
                rule_key: Some(before[2].rule_key.clone()),
                comment: None,
                domain: "c.example.com".to_string(),
                last_good_ip: "10.0.0.3".to_string(),
                last_resolved_at: chrono::Utc::now(),
                egress_allowed: true,
                last_apply_status: "ok".to_string(),
            },
        ],
        last_good_nft_hash: None,
        ..Default::default()
    };
    state.save(last_good_path.to_str().unwrap()).unwrap();

    delete_rule(&mut config, 1).unwrap();
    std::fs::write(&config_path, config.to_toml_string().unwrap()).unwrap();
    prune_last_good_cache_after_rule_delete(config_path.to_str().unwrap(), &config);

    let pruned = LastGoodState::load(last_good_path.to_str().unwrap());
    assert_eq!(pruned.rules.len(), 2);
    assert!(pruned.lookup_by_key(&before[1].rule_key).is_none());
    let c = pruned.lookup_by_key(&before[2].rule_key).unwrap();
    assert_eq!(c.rule_id, "r1");
    assert_eq!(c.last_good_ip, "10.0.0.3");
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit.contains("\"action\":\"last_good.prune\""));
    assert!(audit.contains("\"removed\":1"));
}

#[test]
fn corrupt_last_good_prune_is_nonfatal_for_rule_delete() {
    let dir = safe_write_dir("rule-delete-last-good-corrupt");
    let config_path = dir.join("nat.toml");
    let last_good_path = dir.join("last-good-state.json");
    let audit_path = dir.join("audit.log");
    let mut config = TomlConfig::from_toml_str(
        r#"
[[rules]]
type = "single"
sport = 30080
dport = 80
domain = "a.example.com"
"#,
    )
    .unwrap();
    config.last_good.file = last_good_path.to_string_lossy().to_string();
    config.audit = nat_common::AuditConfig {
        enabled: true,
        file: audit_path.to_string_lossy().to_string(),
        ..Default::default()
    };
    std::fs::write(&config_path, config.to_toml_string().unwrap()).unwrap();
    std::fs::write(&last_good_path, "{not-json").unwrap();

    prune_last_good_cache_after_rule_delete(config_path.to_str().unwrap(), &config);

    assert_eq!(
        std::fs::read_to_string(&last_good_path).unwrap(),
        "{not-json"
    );
    assert!(
        !audit_path.exists(),
        "损坏 last-good 文件只应 WARN，不应写成功 prune audit"
    );
}

#[test]
fn validates_inputs() {
    assert!(parse_port("0").is_err());
    assert!(parse_port("65536").is_err());
    assert!(validate_target_address("   ").is_err());
    assert!(parse_protocol("icmp").is_err());
    assert!(parse_ip_version("both").is_err());
    assert!(validate_access_entry("192.0.2.1").is_ok());
    assert!(validate_access_entry("2001:db8::/64").is_ok());
    assert!(validate_access_entry("example.com").is_err());
}

#[test]
fn validates_optional_snat_ip_input() {
    assert_eq!(parse_optional_snat_ip("").unwrap(), None);
    assert_eq!(
        parse_optional_snat_ip("198.51.100.20").unwrap(),
        Some("198.51.100.20".to_string())
    );
    for value in [
        "example.com",
        "1.2.3.4/32",
        "2001:db8::1",
        "1.2.3.4:443",
        "1.2.3.4 ",
    ] {
        assert!(
            parse_optional_snat_ip(value).is_err(),
            "expected invalid snat_ip input: {value}"
        );
    }
}

#[test]
fn new_rule_zero_cancels_without_consuming_more_input() {
    for (version, answers) in [
        (IpVersion::V4, vec!["0"]),
        (IpVersion::V4, vec!["aly-sp", "0"]),
        (IpVersion::V4, vec!["", "0"]),
        (IpVersion::V6, vec!["0"]),
        (IpVersion::All, vec!["0"]),
    ] {
        let mut values = answers.into_iter();
        let extras =
            prompt_new_rule_extras(version, |_| Ok(values.next().unwrap().into())).unwrap();
        assert!(extras.is_none());
        assert!(values.next().is_none());
    }
}

#[test]
fn new_rule_only_standalone_cancel_keys_stop_input() {
    for input in ["", "q1", "aly-sp-0", "10.0.0.10"] {
        let value = read_new_rule_line("", |_| Ok(input.into())).unwrap();
        assert_eq!(value.as_deref(), Some(input));
    }
    for input in ["0", "q", "Q"] {
        assert!(
            read_new_rule_line("", |_| Ok(input.into()))
                .unwrap()
                .is_none()
        );
        assert!(
            prompt_result_to_rule_edit_input(Ok(input.into()))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn menu_input_eof_cancels_but_io_errors_propagate() {
    let read_error =
        |kind| prompt_checked("test", false, |_| Err(io::Error::from(kind)), parse_index);
    assert_eq!(read_error(io::ErrorKind::UnexpectedEof).unwrap(), None);
    assert_eq!(
        read_error(io::ErrorKind::PermissionDenied)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn menu_input_retries_without_treating_zero_as_cancel_for_quota() {
    for (allow_zero, input, expected) in [
        (true, "0", Some(0)),
        (false, "0", None),
        (true, "q", None),
        (false, "Q", None),
        (false, "3", Some(3)),
    ] {
        let mut answers = ["bad", input].into_iter();
        let value = prompt_checked(
            "test",
            allow_zero,
            |_| Ok(answers.next().unwrap().into()),
            parse_index,
        )
        .unwrap();
        assert_eq!(value, expected);
        assert!(answers.next().is_none());
    }
}

#[test]
fn new_rule_extras_skip_ipv4_snat_for_other_families() {
    for version in [IpVersion::V6, IpVersion::All] {
        let extras = prompt_new_rule_extras(version, |prompt| {
            assert!(prompt.contains("comment"));
            Ok("aly-sp".into())
        })
        .unwrap()
        .unwrap();
        assert_eq!(extras.comment.as_deref(), Some("aly-sp"));
        assert_eq!(extras.snat_ip, None);
    }
}

#[test]
fn new_rule_extras_retries_snat_and_keeps_comment() {
    for snat in ["", "198.51.100.20"] {
        let mut values = ["aly-sp", "2001:db8::1", snat, "aly-sp"].into_iter();
        let extras =
            prompt_new_rule_extras(IpVersion::V4, |_| Ok(values.next().unwrap().to_string()))
                .unwrap()
                .unwrap();
        assert_eq!(
            extras.snat_ip.as_deref(),
            if snat.is_empty() { None } else { Some(snat) }
        );
        assert_eq!(extras.comment.as_deref(), Some("aly-sp"));
        assert!(values.next().is_none());
    }
}

#[test]
fn new_rule_extras_propagates_prompt_errors() {
    for retry in [false, true] {
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::PermissionDenied,
        ] {
            let mut calls = 0;
            let result = prompt_new_rule_extras(IpVersion::V4, |_| {
                calls += 1;
                assert!(
                    calls <= if retry { 2 } else { 1 },
                    "unexpected prompt retry"
                );
                if retry && calls == 1 {
                    Ok("aly-sp".to_string())
                } else {
                    Err(io::Error::new(kind, "input unavailable"))
                }
            });
            let error = match result {
                Err(error) => error,
                Ok(_) => panic!("prompt error should be returned"),
            };
            assert_eq!(error.kind(), kind);
            assert_eq!(calls, if retry { 2 } else { 1 });
        }
    }
}
