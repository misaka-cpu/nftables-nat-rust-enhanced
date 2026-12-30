//! DNS 解析告警独立于 last-good 回退和统计推送。每次真实刷新只处理一轮。
use chrono::{DateTime, Duration, Utc};
use log::warn;
use nat_common::{
    TelegramConfig, atomic, dynamic_whitelist::DynamicWhitelistEvent as Source,
    last_good::ResolutionEvent as Target, stats,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
};

pub(crate) const THRESHOLD: u8 = 3;
pub(crate) const RETRY: Duration = Duration::minutes(5);

#[derive(Default, Serialize, Deserialize, PartialEq, Eq, Clone)]
struct Incident {
    failures: u8,
    reported: bool,
    retry_at: Option<DateTime<Utc>>,
}

type State = BTreeMap<String, Incident>;

struct Observation {
    key: String,
    domain: String,
    result: Result<String, &'static str>,
}

fn target(event: &Target) -> Option<Observation> {
    let (key, domain, result) = match event {
        Target::LiveResolved {
            rule_key,
            domain,
            ip,
            ..
        } => (rule_key, domain, Ok(ip.clone())),
        Target::LastGoodUsed {
            rule_key, domain, ..
        } => (rule_key, domain, Err("使用上次成功 IP")),
        Target::ResolveFailedNoCache {
            rule_key, domain, ..
        } => (rule_key, domain, Err("无可用回退 IP")),
        Target::EgressSkipped { .. } => return None,
    };
    Some(Observation {
        key: key.clone()?,
        domain: domain.clone(),
        result,
    })
}

pub(crate) fn source_key(name: &str, domain: &str) -> String {
    format!("{name}\n{domain}")
}

pub(crate) fn configured(config: &TelegramConfig) -> bool {
    config.enabled && !config.bot_token.trim().is_empty() && !config.chat_id.trim().is_empty()
}

pub(crate) fn targets(file: &str, config: &TelegramConfig, events: &[Target], complete: bool) {
    if !configured(config) {
        return;
    }
    process(
        file,
        "目标 DDNS",
        events.iter().filter_map(target),
        complete,
        Utc::now(),
        |text| stats::send_telegram_with(config, text, crate::telegram::send_telegram_http),
    );
}

// 恢复消息包含解析结果和生效来源，调用方不再为同一来源单发地址变更消息。
pub(crate) fn sources(
    file: &str,
    events: &[Source],
    send: impl FnOnce(&str) -> Result<(), String>,
) -> BTreeSet<String> {
    let observations = events.iter().filter_map(|event| {
        let (name, domain, result) = match event {
            Source::ResolveSuccess {
                name,
                domain,
                ips,
                effective_sources,
                ..
            } => {
                let mut addresses = crate::format_ip_list_truncated(ips, 8);
                if ips != effective_sources {
                    addresses.push_str(&format!(
                        "，生效来源 {}",
                        crate::format_ip_list_truncated(effective_sources, 8)
                    ));
                }
                (name, domain, Ok(addresses))
            }
            Source::ResolveFail {
                name,
                domain,
                using_last_good,
                ..
            } => (
                name,
                domain,
                Err(if *using_last_good {
                    "使用上次成功 IP"
                } else {
                    "无可用回退 IP"
                }),
            ),
            _ => return None,
        };
        Some(Observation {
            key: source_key(name, domain),
            domain: format!("{name} ({domain})"),
            result,
        })
    });
    process(file, "动态白名单", observations, true, Utc::now(), send)
}

fn save(path: &str, state: &State) -> io::Result<()> {
    let json = serde_json::to_string(state)?;
    atomic::write_atomic(path, &json)
}

// 手动刷新与服务共享状态。锁文件独立于原子替换的 JSON，直到本轮发送结果落盘才释放。
fn locked_state(path: &str) -> io::Result<(fs::File, State)> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        fs::create_dir_all(parent)?;
    }
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{path}.lock"))?;
    lock.lock()?;
    let state = match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => State::new(),
        Err(e) => return Err(e),
    };
    Ok((lock, state))
}

fn process(
    file: &str,
    kind: &str,
    observations: impl Iterator<Item = Observation>,
    complete: bool,
    now: DateTime<Utc>,
    send: impl FnOnce(&str) -> Result<(), String>,
) -> BTreeSet<String> {
    let path = format!("{file}.alerts.json");
    let observations: Vec<_> = observations.collect();
    if observations.iter().all(|obs| obs.result.is_ok()) && !std::path::Path::new(&path).exists() {
        return BTreeSet::new();
    }
    let (_lock, mut state) = match locked_state(&path) {
        Ok(locked) => locked,
        Err(e) => {
            warn!("读取 {kind} 告警状态失败: {e}");
            return BTreeSet::new();
        }
    };
    let previous = state.clone();
    let mut seen = BTreeSet::new();
    let mut recovering = BTreeSet::new();
    let mut pending = Vec::new();
    let mut lines = BTreeSet::new();
    let mut message = kind.to_string();
    let mut deferred = false;
    for Observation {
        key,
        domain,
        result,
    } in observations
    {
        if !seen.insert(key.clone()) {
            continue;
        }
        let incident = state.entry(key.clone()).or_default();
        if result.is_ok() {
            if !incident.reported {
                state.remove(&key);
                continue;
            }
            recovering.insert(key.clone());
        } else {
            incident.failures = incident.failures.saturating_add(1).min(THRESHOLD);
            if incident.reported || incident.failures < THRESHOLD {
                continue;
            }
        }
        if incident.retry_at.is_some_and(|retry| now < retry) {
            continue;
        }
        let line = match result {
            Ok(ip) => format!("解析恢复 · {domain} → {ip}"),
            Err(reason) => format!("解析失败（连续至少 {THRESHOLD} 次）· {domain} · {reason}"),
        };
        if !lines.contains(&line) {
            if message.len() + line.len() > 3800 {
                deferred = true;
                continue;
            }
            message.push('\n');
            message.push_str(&line);
            lines.insert(line);
        }
        pending.push(key);
        incident.retry_at = Some(now + RETRY);
    }
    // 脚本生成中断时，尚未解析的规则不应丢失故障记录。
    if complete {
        state.retain(|key, _| seen.contains(key));
    }
    // 先保存重试时间，避免断网或服务重启时每轮都尝试推送。
    if state != previous
        && let Err(e) = save(&path, &state)
    {
        warn!("保存 {kind} 告警状态失败，跳过本轮推送: {e}");
        return recovering;
    }
    if pending.is_empty() {
        return recovering;
    }
    if deferred {
        message.push_str("\n其余仍需通知的域名将在后续刷新时分批发送。");
    }
    if send(&message).is_err() {
        warn!(
            "{kind} Telegram 告警发送失败，{} 分钟后可重试",
            RETRY.num_minutes()
        );
        return recovering;
    }
    for key in pending {
        if recovering.contains(&key) {
            state.remove(&key);
        } else if let Some(incident) = state.get_mut(&key) {
            incident.reported = true;
            incident.retry_at = None;
        }
    }
    if let Err(e) = save(&path, &state) {
        warn!("保存 {kind} 告警发送结果失败: {e}");
    }
    recovering
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn target_event(key: &str, success: bool) -> Target {
        if success {
            Target::LiveResolved {
                rule_id: "r1".into(),
                rule_key: Some(key.into()),
                comment: None,
                domain: "target.example.com".into(),
                ip: "192.0.2.9".into(),
            }
        } else {
            Target::LastGoodUsed {
                rule_id: "r0".into(),
                rule_key: Some(key.into()),
                comment: None,
                domain: "target.example.com".into(),
                ip: "192.0.2.9".into(),
                original_error: "PRIVATE_DNS_ERROR".into(),
            }
        }
    }

    fn state_file(name: &str) -> String {
        std::env::temp_dir()
            .join(format!(
                "nat-alert-{name}-{}-{}",
                std::process::id(),
                Utc::now().timestamp_nanos_opt().unwrap_or(0)
            ))
            .to_string_lossy()
            .into_owned()
    }

    fn cleanup(file: &str) {
        fs::remove_file(format!("{file}.alerts.json.lock")).unwrap();
        fs::remove_file(format!("{file}.alerts.json")).unwrap();
    }

    #[test]
    fn dns_alerts_count_once_per_round_and_reset_short_failures() {
        let file = state_file("rounds");
        let mut messages = Vec::new();
        for (success, count) in [
            (false, 0),
            (false, 0),
            (true, 0),
            (false, 0),
            (false, 0),
            (false, 1),
            (false, 1),
            (true, 2),
            (true, 2),
        ] {
            let events = [
                target_event("route-a", success),
                target_event("route-a", success),
                target_event("route-b", success),
            ];
            process(
                &file,
                "目标 DDNS",
                events.iter().filter_map(target),
                true,
                Utc::now(),
                |msg| {
                    messages.push(msg.to_owned());
                    Ok(())
                },
            );
            assert_eq!(messages.len(), count);
        }
        assert_eq!(messages[0].matches("target.example.com").count(), 1);
        assert!(messages[0].contains("使用上次成功 IP"));
        assert!(!messages[0].contains("PRIVATE_DNS_ERROR"));
        assert!(messages[1].contains("解析恢复") && messages[1].contains("192.0.2.9"));
        cleanup(&file);
    }

    #[test]
    fn dns_alerts_long_batches_only_confirm_included_domains() {
        let file = state_file("large");
        let mut delivered = Vec::new();
        for _ in 0..8 {
            let observations = (0..120).map(|i| Observation {
                key: i.to_string(),
                domain: format!("domain-{i}.example.com"),
                result: Err("无可用回退 IP"),
            });
            process(&file, "目标 DDNS", observations, true, Utc::now(), |msg| {
                assert!(msg.len() <= 4096);
                delivered.push(msg.to_owned());
                Ok(())
            });
        }
        let all = delivered.join("\n");
        for i in 0..120 {
            assert_eq!(all.matches(&format!("domain-{i}.example.com")).count(), 1);
        }
        cleanup(&file);
    }

    #[test]
    fn dns_alerts_partial_and_concurrent_refreshes_preserve_one_incident() {
        let file = state_file("concurrent");
        let failure = target_event("route", false);
        let run = || {
            let mut sent = 0;
            process(
                &file,
                "目标 DDNS",
                target(&failure).into_iter(),
                true,
                Utc::now(),
                |_| {
                    sent += 1;
                    Ok(())
                },
            );
            sent
        };
        assert_eq!(run(), 0);
        process(
            &file,
            "目标 DDNS",
            std::iter::empty(),
            false,
            Utc::now(),
            |_| panic!("no events"),
        );
        assert_eq!(run(), 0);
        std::thread::scope(|scope| {
            let concurrent = scope.spawn(run);
            assert_eq!(run() + concurrent.join().unwrap(), 1);
        });
        assert_eq!(run(), 0);
        cleanup(&file);
    }

    #[test]
    fn dns_alerts_ignore_unconfigured_telegram_and_non_dns_events() {
        let mut cfg = TelegramConfig::default();
        assert!(!configured(&cfg));
        cfg.enabled = true;
        cfg.chat_id = "42".into();
        cfg.bot_token = "  ".into();
        assert!(!configured(&cfg));
        let mut literal = target_event("route", false);
        if let Target::LastGoodUsed { rule_key, .. } = &mut literal {
            *rule_key = None;
        }
        assert!(target(&literal).is_none());
        assert!(
            target(&Target::EgressSkipped {
                rule_id: "r0".into(),
                rule_key: Some("route".into()),
                comment: None,
                ip: "192.0.2.1".into(),
                source: nat_common::last_good::ResolveSource::Live,
            })
            .is_none()
        );
    }

    #[test]
    fn dns_alerts_retry_only_after_cooldown_and_confirmed_delivery() {
        let file = state_file("retry");
        let now = Utc::now();
        let mut attempts = Vec::new();
        for (sec, success, delivered) in [
            (0, false, false),
            (1, false, false),
            (2, false, false),
            (301, false, true),
            (302, false, true),
            (303, false, true),
            (304, true, false),
            (603, true, true),
            (604, true, true),
            (605, true, true),
        ] {
            let event = target_event("k", success);
            process(
                &file,
                "目标 DDNS",
                target(&event).into_iter(),
                true,
                now + Duration::seconds(sec),
                |msg| {
                    attempts.push((sec, msg.contains("解析恢复")));
                    if delivered {
                        Ok(())
                    } else {
                        Err("mock".into())
                    }
                },
            );
        }
        assert_eq!(
            attempts,
            [(2, false), (302, false), (304, true), (604, true)]
        );
        cleanup(&file);
    }

    #[test]
    fn dns_alerts_no_recovery_for_unsent_or_replaced_targets() {
        let file = state_file("replace");
        let mut attempts = 0;
        for (key, success) in [
            ("a", false),
            ("a", false),
            ("b", false),
            ("b", false),
            ("b", false),
            ("b", true),
        ] {
            process(
                &file,
                "目标 DDNS",
                target(&target_event(key, success)).into_iter(),
                true,
                Utc::now(),
                |msg| {
                    assert!(msg.contains("解析失败"));
                    attempts += 1;
                    Err("mock".into())
                },
            );
        }
        assert_eq!(attempts, 1);
        cleanup(&file);
    }
}
