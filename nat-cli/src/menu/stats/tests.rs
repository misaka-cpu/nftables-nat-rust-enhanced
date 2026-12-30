use super::*;
use nat_common::stats::StatsState;
use nat_common::stats::{Counter, RuleTraffic};

#[test]
fn formats_stats_top10() {
    let mut state = StatsState {
        daily_total_bytes: 300,
        monthly_total_bytes: 300,
        ..Default::default()
    };
    for index in 0..12 {
        let id = format!("r{index}");
        state.per_rule_daily_bytes.insert(id.clone(), 1024 + index);
        state
            .per_rule_monthly_bytes
            .insert(id.clone(), 2048 + index);
        state.rule_labels.insert(
            id,
            format!("rule-{index}: 300{index} -> example.com:80/tcp"),
        );
    }
    state.rules = vec![RuleTraffic {
        id: "unused".to_string(),
        label: "unused".to_string(),
        daily_bytes: 0,
        monthly_bytes: 0,
    }];
    let lines = format_stats_top10(&state);
    assert_eq!(lines.len(), 10);
    assert!(lines[0].contains("rule-11"));
}

#[test]
fn formats_stats_overview_with_mode_and_baseline_hints() {
    let mut state = StatsState::default();
    state.last_counters.insert(
        "r0:out".to_string(),
        Counter {
            packets: 1,
            bytes: 100,
        },
    );
    state.last_counters.insert(
        "r0:in".to_string(),
        Counter {
            packets: 0,
            bytes: 0,
        },
    );
    let config = StatsConfig {
        traffic_mode: TrafficMode::Both,
        ..Default::default()
    };
    let lines = format_stats_overview(&config, &state).join("\n");
    assert!(lines.contains("统计口径：both 双向 out + in"));
    assert!(lines.contains("首次采集可能仅建立 baseline"));
    assert!(lines.contains("目标可能没有返回流量"));
}
