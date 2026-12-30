//! 动态 DDNS 来源白名单 state 与纯刷新逻辑。
//!
//! 该模块只处理“来源 IP 白名单”的动态解析状态，不复用目标 last-good state，
//! 也不接触 egress_control / 目标域名解析。

use crate::{DynamicWhitelistConfig, atomic, validate_access_entry};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicWhitelistState {
    #[serde(default)]
    pub domains: Vec<DynamicWhitelistDomainState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DynamicWhitelistDomainState {
    pub name: String,
    pub domain: String,
    #[serde(default)]
    pub last_good_ips: Vec<String>,
    #[serde(default)]
    pub current_ips: Vec<String>,
    /// 上一次成功解析得到的原始 IP，便于排查；与 `last_good_ips` 同步更新。
    #[serde(default)]
    pub raw_ips: Vec<String>,
    /// 当前生效的来源条目，已应用 `cidr_expand_ipv4` 扩展。
    /// 用于 nft 规则生成与状态展示。
    #[serde(default)]
    pub effective_sources: Vec<String>,
    /// 当前生效条目对应的 IPv4 CIDR 扩展模式，写入 state 便于排查。
    /// 旧 state 缺失时反序列化为 0，会触发下一轮重算。
    #[serde(default)]
    pub cidr_expand_ipv4: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
    #[serde(default)]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub ipv4: bool,
    #[serde(default)]
    pub ipv6: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynamicWhitelistPruneResult {
    pub before: usize,
    pub after: usize,
    pub removed: usize,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynamicWhitelistEvent {
    ResolveSuccess {
        name: String,
        domain: String,
        ips: Vec<String>,
        raw_ips: Vec<String>,
        effective_sources: Vec<String>,
        cidr_expand_ipv4: u8,
        changed: bool,
    },
    ResolveFail {
        name: String,
        domain: String,
        error: String,
        using_last_good: bool,
    },
    StalePruned {
        name: String,
        old_domain: String,
        new_domain: String,
    },
    Change {
        name: String,
        domain: String,
        old_ips: Vec<String>,
        new_ips: Vec<String>,
        old_effective_sources: Vec<String>,
        new_effective_sources: Vec<String>,
        cidr_expand_ipv4: u8,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicWhitelistRefreshResult {
    pub state: DynamicWhitelistState,
    pub events: Vec<DynamicWhitelistEvent>,
}

impl DynamicWhitelistState {
    pub fn try_load(path: &str) -> io::Result<Self> {
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        serde_json::from_str::<Self>(&content)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn load(path: &str) -> Self {
        match Self::try_load(path) {
            Ok(state) => state,
            Err(e) => {
                log::warn!("dynamic whitelist state 读取或解析失败 ({path}): {e}");
                Self::default()
            }
        }
    }

    pub fn save(&self, path: &str) -> io::Result<()> {
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::other(format!("dynamic whitelist state serialize: {e}")))?;
        atomic::write_atomic(path, &body)
    }

    pub fn find_domain_state(
        &self,
        name: &str,
        domain: &str,
    ) -> Option<&DynamicWhitelistDomainState> {
        self.domains
            .iter()
            .filter(|state| state.name == name && state.domain == domain)
            // v0.9.3 可能同时保存禁用项和启用项，优先读取实际解析过的那一条。
            .max_by_key(|state| !state.current_ips.is_empty() || state.error.is_some())
    }

    pub fn find_domain_state_by_name(&self, name: &str) -> Option<&DynamicWhitelistDomainState> {
        self.domains.iter().find(|state| state.name == name)
    }

    pub fn prune_for_config(
        &mut self,
        config: &DynamicWhitelistConfig,
    ) -> DynamicWhitelistPruneResult {
        let before = self.domains.len();
        self.domains.retain(|state| {
            config
                .domains
                .iter()
                .any(|domain| domain.name == state.name && domain.domain == state.domain)
        });
        let after = self.domains.len();
        DynamicWhitelistPruneResult {
            before,
            after,
            removed: before.saturating_sub(after),
            changed: before != after,
        }
    }
}

pub fn refresh_state_with_resolver<F>(
    config: &DynamicWhitelistConfig,
    previous: &DynamicWhitelistState,
    mut resolver: F,
    now: DateTime<Utc>,
) -> DynamicWhitelistRefreshResult
where
    F: FnMut(&str) -> Result<Vec<IpAddr>, String>,
{
    if !config.enabled {
        return DynamicWhitelistRefreshResult {
            state: previous.clone(),
            events: Vec::new(),
        };
    }

    let cidr_expand_ipv4 = config.cidr_expand_ipv4;
    let mut domains = Vec::new();
    let mut events = Vec::new();
    // 兼容旧配置中重复的来源，同名同域只解析一次，任一启用即生效。
    let mut seen = BTreeSet::new();
    for domain_config in &config.domains {
        let key = (&domain_config.name, &domain_config.domain);
        if !seen.insert(key) {
            continue;
        }
        let previous_domain =
            previous.find_domain_state(&domain_config.name, &domain_config.domain);
        if previous_domain.is_none()
            && let Some(stale_domain) = previous.find_domain_state_by_name(&domain_config.name)
            && stale_domain.domain != domain_config.domain
        {
            events.push(DynamicWhitelistEvent::StalePruned {
                name: domain_config.name.clone(),
                old_domain: stale_domain.domain.clone(),
                new_domain: domain_config.domain.clone(),
            });
        }
        if !domain_config.enabled
            && !config
                .domains
                .iter()
                .any(|d| d.enabled && (&d.name, &d.domain) == key)
        {
            domains.push(disabled_domain_state(
                config,
                domain_config,
                previous_domain,
            ));
            continue;
        }

        let result = if config.resolve_ipv4 || config.resolve_ipv6 {
            resolver(&domain_config.domain).and_then(|ips| filter_resolved_ips(config, ips))
        } else {
            Err("resolve_ipv4=false 且 resolve_ipv6=false，没有启用任何解析类型".to_string())
        };

        match result {
            Ok(new_ips) => {
                let old_ips = previous_domain
                    .map(|state| state.current_ips.clone())
                    .unwrap_or_default();
                let old_effective_sources = previous_domain
                    .map(|state| state.effective_sources.clone())
                    .unwrap_or_default();
                let new_effective_sources = expand_effective_sources(&new_ips, cidr_expand_ipv4);
                let changed = old_effective_sources != new_effective_sources;
                events.push(DynamicWhitelistEvent::ResolveSuccess {
                    name: domain_config.name.clone(),
                    domain: domain_config.domain.clone(),
                    ips: new_ips.clone(),
                    raw_ips: new_ips.clone(),
                    effective_sources: new_effective_sources.clone(),
                    cidr_expand_ipv4,
                    changed,
                });
                if changed {
                    events.push(DynamicWhitelistEvent::Change {
                        name: domain_config.name.clone(),
                        domain: domain_config.domain.clone(),
                        old_ips,
                        new_ips: new_ips.clone(),
                        old_effective_sources,
                        new_effective_sources: new_effective_sources.clone(),
                        cidr_expand_ipv4,
                    });
                }
                domains.push(DynamicWhitelistDomainState {
                    name: domain_config.name.clone(),
                    domain: domain_config.domain.clone(),
                    last_good_ips: new_ips.clone(),
                    current_ips: new_ips.clone(),
                    raw_ips: new_ips,
                    effective_sources: new_effective_sources,
                    cidr_expand_ipv4,
                    resolved_at: Some(now.to_rfc3339()),
                    stale: false,
                    error: None,
                    ipv4: config.resolve_ipv4,
                    ipv6: config.resolve_ipv6,
                });
            }
            Err(error) => {
                let last_good_ips = previous_domain
                    .map(|state| allowed_cached_ips(config, &state.last_good_ips))
                    .unwrap_or_default();
                let using_last_good =
                    config.use_last_good_on_dns_failure && !last_good_ips.is_empty();
                let (current_ips, effective_sources) = if using_last_good {
                    let sources = expand_effective_sources(&last_good_ips, cidr_expand_ipv4);
                    (last_good_ips.clone(), sources)
                } else {
                    (Vec::new(), Vec::new())
                };
                events.push(DynamicWhitelistEvent::ResolveFail {
                    name: domain_config.name.clone(),
                    domain: domain_config.domain.clone(),
                    error: error.clone(),
                    using_last_good,
                });
                let raw_ips = if using_last_good {
                    last_good_ips.clone()
                } else {
                    Vec::new()
                };
                domains.push(DynamicWhitelistDomainState {
                    name: domain_config.name.clone(),
                    domain: domain_config.domain.clone(),
                    last_good_ips,
                    current_ips,
                    raw_ips,
                    effective_sources,
                    cidr_expand_ipv4,
                    resolved_at: previous_domain.and_then(|state| state.resolved_at.clone()),
                    stale: using_last_good,
                    error: Some(error),
                    ipv4: config.resolve_ipv4,
                    ipv6: config.resolve_ipv6,
                });
            }
        }
    }

    DynamicWhitelistRefreshResult {
        state: DynamicWhitelistState { domains },
        events,
    }
}

fn allowed_cached_ips(config: &DynamicWhitelistConfig, ips: &[String]) -> Vec<String> {
    ips.iter()
        .filter(|raw| match raw.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => config.resolve_ipv4,
            Ok(IpAddr::V6(_)) => config.resolve_ipv6,
            Err(_) => false,
        })
        .cloned()
        .collect()
}

/// 两次 DNS 刷新之间配置可能已变更，不能直接沿用旧的放行范围。
pub fn current_ips_for_domain(
    config: &DynamicWhitelistConfig,
    state: &DynamicWhitelistDomainState,
) -> Vec<String> {
    if !config.enabled || (state.stale && !config.use_last_good_on_dns_failure) {
        return Vec::new();
    }
    allowed_cached_ips(config, &state.current_ips)
}

/// 把原始 IP 列表按 IPv4 CIDR 扩展规则转换为最终生效来源条目。
///
/// - `cidr_expand_ipv4 = 32` 或其它非 24 值：保留原始 IPv4 字符串（IPv6 同样原样保留）。
/// - `cidr_expand_ipv4 = 24`：把每个 IPv4 地址扩展为对应的 /24 网络字符串。
/// - IPv6 不做扩展。
/// - 结果去重并按字符串排序，避免输出顺序受输入顺序影响。
pub fn expand_effective_sources(raw_ips: &[String], cidr_expand_ipv4: u8) -> Vec<String> {
    let mut result = BTreeSet::new();
    for raw in raw_ips {
        if cidr_expand_ipv4 == 24
            && let Ok(IpAddr::V4(ipv4)) = raw.parse::<IpAddr>()
        {
            result.insert(format_ipv4_network(ipv4, 24));
            continue;
        }
        result.insert(raw.clone());
    }
    result.into_iter().collect()
}

fn format_ipv4_network(ip: Ipv4Addr, prefix: u8) -> String {
    debug_assert!(prefix <= 32);
    let host_bits = 32 - prefix;
    let mask: u32 = if host_bits == 32 {
        0
    } else {
        u32::MAX << host_bits
    };
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    format!("{network}/{prefix}")
}

pub fn current_ips_for_config(
    config: &DynamicWhitelistConfig,
    state: &DynamicWhitelistState,
) -> Vec<String> {
    if !config.enabled {
        return Vec::new();
    }
    let mut values = BTreeSet::new();
    for domain_config in config.domains.iter().filter(|domain| domain.enabled) {
        let Some(domain_state) =
            state.find_domain_state(&domain_config.name, &domain_config.domain)
        else {
            continue;
        };
        values.extend(current_ips_for_domain(config, domain_state));
    }
    values.into_iter().collect()
}

/// 先按当前解析和回退配置过滤域名缓存，再使用当前的 IPv4 扩展范围。
pub fn effective_sources_for_config(
    config: &DynamicWhitelistConfig,
    state: &DynamicWhitelistState,
) -> Vec<String> {
    expand_effective_sources(
        &current_ips_for_config(config, state),
        config.cidr_expand_ipv4,
    )
}

pub fn file_sources_for_config(config: &DynamicWhitelistConfig) -> io::Result<Vec<String>> {
    if !config.enabled {
        return Ok(Vec::new());
    }
    read_file_sources(&config.file_sources)
}

pub fn read_file_sources(paths: &[String]) -> io::Result<Vec<String>> {
    let (values, empty_paths) = read_file_sources_impl(paths)?;
    for path in &empty_paths {
        log::warn!("dynamic whitelist file source is empty ({path})");
    }
    Ok(values)
}

/// 返回 (去重后的条目, 自身不含有效条目的文件路径)。判空按单文件解析出的
/// 有效条目数统计，条目与其它文件重复（BTreeSet 不增长）不算空。
fn read_file_sources_impl(paths: &[String]) -> io::Result<(Vec<String>, Vec<String>)> {
    let mut values = BTreeSet::new();
    let mut empty_paths = Vec::new();
    for path in paths {
        let path = path.trim();
        if path.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dynamic whitelist file source path is empty",
            ));
        }

        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                log::warn!("dynamic whitelist file source not found ({path}); no entries loaded");
                continue;
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("dynamic whitelist file source read failed ({path}): {e}"),
                ));
            }
        };

        let mut file_entries = 0usize;
        for (line_idx, raw_line) in content.lines().enumerate() {
            let entry = raw_line.trim();
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            validate_access_entry(entry).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "dynamic whitelist file source {path}:{} invalid entry {entry:?}: {e}",
                        line_idx + 1
                    ),
                )
            })?;
            values.insert(entry.to_string());
            file_entries += 1;
        }

        if file_entries == 0 {
            empty_paths.push(path.to_string());
        }
    }

    Ok((values.into_iter().collect(), empty_paths))
}

/// 按指定的 IPv4 扩展范围查看单个域名的历史快照。
/// 这里不检查当前的解析和回退开关。生成规则时应使用 [effective_sources_for_config]。
pub fn effective_sources_view(
    state: &DynamicWhitelistDomainState,
    cidr_expand_ipv4: u8,
) -> Vec<String> {
    if state.cidr_expand_ipv4 == cidr_expand_ipv4 && !state.effective_sources.is_empty() {
        return state.effective_sources.clone();
    }
    expand_effective_sources(&state.current_ips, cidr_expand_ipv4)
}

pub fn stale_count_for_config(
    config: &DynamicWhitelistConfig,
    state: &DynamicWhitelistState,
) -> usize {
    if !config.enabled {
        return 0;
    }
    let mut seen = BTreeSet::new();
    config
        .domains
        .iter()
        .filter(|domain| domain.enabled && seen.insert((&domain.name, &domain.domain)))
        .filter(|domain| {
            state
                .find_domain_state(&domain.name, &domain.domain)
                .map(|state| state.stale)
                .unwrap_or(false)
        })
        .count()
}

pub fn latest_success_at_for_config(
    config: &DynamicWhitelistConfig,
    state: &DynamicWhitelistState,
) -> Option<String> {
    if !config.enabled {
        return None;
    }
    config
        .domains
        .iter()
        .filter(|domain| domain.enabled)
        .filter_map(|domain| state.find_domain_state(&domain.name, &domain.domain))
        .filter_map(|state| state.resolved_at.clone())
        .max()
}

fn disabled_domain_state(
    config: &DynamicWhitelistConfig,
    domain_config: &crate::DynamicWhitelistDomainConfig,
    previous_domain: Option<&DynamicWhitelistDomainState>,
) -> DynamicWhitelistDomainState {
    DynamicWhitelistDomainState {
        name: domain_config.name.clone(),
        domain: domain_config.domain.clone(),
        last_good_ips: previous_domain
            .map(|state| state.last_good_ips.clone())
            .unwrap_or_default(),
        current_ips: Vec::new(),
        raw_ips: Vec::new(),
        effective_sources: Vec::new(),
        cidr_expand_ipv4: config.cidr_expand_ipv4,
        resolved_at: previous_domain.and_then(|state| state.resolved_at.clone()),
        stale: false,
        error: None,
        ipv4: config.resolve_ipv4,
        ipv6: config.resolve_ipv6,
    }
}

fn filter_resolved_ips(
    config: &DynamicWhitelistConfig,
    ips: Vec<IpAddr>,
) -> Result<Vec<String>, String> {
    let mut values = BTreeSet::new();
    for ip in ips {
        let allowed = match ip {
            IpAddr::V4(_) => config.resolve_ipv4,
            IpAddr::V6(_) => config.resolve_ipv6,
        };
        if allowed {
            values.insert(ip.to_string());
        }
    }
    let filtered: Vec<String> = values.into_iter().collect();
    if filtered.is_empty() {
        return Err(no_usable_record_message(config));
    }
    Ok(filtered)
}

fn no_usable_record_message(config: &DynamicWhitelistConfig) -> String {
    match (config.resolve_ipv4, config.resolve_ipv6) {
        (true, false) => "未解析到可用 A 记录".to_string(),
        (false, true) => "未解析到可用 AAAA 记录".to_string(),
        (true, true) => "未解析到可用 A/AAAA 记录".to_string(),
        (false, false) => "resolve_ipv4=false 且 resolve_ipv6=false".to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{DynamicWhitelistDomainConfig, validate_dynamic_whitelist_domain};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn config_with_domain() -> DynamicWhitelistConfig {
        DynamicWhitelistConfig {
            enabled: true,
            domains: vec![DynamicWhitelistDomainConfig {
                name: "home".to_string(),
                domain: "home.example.com".to_string(),
                enabled: true,
            }],
            ..Default::default()
        }
    }

    fn config_with_domain_name(name: &str, domain: &str) -> DynamicWhitelistConfig {
        DynamicWhitelistConfig {
            enabled: true,
            domains: vec![DynamicWhitelistDomainConfig {
                name: name.to_string(),
                domain: domain.to_string(),
                enabled: true,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn duplicate_sources_prefer_enabled_and_resolve_once() {
        let mut config = config_with_domain();
        let mut disabled = config.domains[0].clone();
        disabled.enabled = false;
        let ip = "203.0.113.33";
        let mut previous = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![ip.parse().unwrap()]),
            Utc::now(),
        )
        .state;
        // 旧版按配置顺序保存状态，首个禁用项的空记录不能遮住有效结果。
        previous
            .domains
            .insert(0, disabled_domain_state(&config, &disabled, None));
        config.domains.push(config.domains[0].clone());
        config.domains.insert(0, disabled);
        assert_eq!(current_ips_for_config(&config, &previous), [ip]);
        let result = refresh_state_with_resolver(
            &config,
            &previous,
            |_| Ok(vec![ip.parse().unwrap()]),
            Utc::now(),
        );
        assert_eq!(result.state.domains.len(), 1);
        assert!(matches!(
            result.events.as_slice(),
            [DynamicWhitelistEvent::ResolveSuccess { changed: false, .. }]
        ));
        assert_eq!(current_ips_for_config(&config, &result.state), [ip]);
        let outage = refresh_state_with_resolver(
            &config,
            &result.state,
            |_| Err("offline".into()),
            Utc::now(),
        );
        assert_eq!(stale_count_for_config(&config, &outage.state), 1);
        for entry in &mut config.domains {
            entry.enabled = false;
        }
        let off = refresh_state_with_resolver(
            &config,
            &result.state,
            |_| panic!("disabled domain"),
            Utc::now(),
        );
        assert!(off.state.domains[0].current_ips.is_empty());
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "dynamic-whitelist-{name}-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn file_sources_parse_ip_cidr_ipv6_comments_and_blanks() {
        let path = temp_path("file-source-parse");
        fs::write(
            &path,
            "\n# comment\n203.0.113.10\n203.0.113.0/24\n2001:db8::1\n203.0.113.10\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));

        let sources = read_file_sources(&[path.to_string_lossy().to_string()])
            .unwrap_or_else(|e| panic!("{e}"));

        assert_eq!(
            sources,
            vec!["2001:db8::1", "203.0.113.0/24", "203.0.113.10"]
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn file_sources_missing_file_contributes_empty() {
        let path = temp_path("file-source-missing");
        let sources = read_file_sources(&[path.to_string_lossy().to_string()])
            .unwrap_or_else(|e| panic!("{e}"));

        assert!(sources.is_empty());
    }

    #[test]
    fn file_sources_reject_invalid_entry() {
        let path = temp_path("file-source-invalid");
        fs::write(&path, "example.com\n").unwrap_or_else(|e| panic!("{e}"));

        let err = read_file_sources(&[path.to_string_lossy().to_string()]).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("example.com"));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn file_sources_duplicate_entries_across_files_not_flagged_empty() {
        let first = temp_path("file-source-dup-first");
        let second = temp_path("file-source-dup-second");
        fs::write(&first, "203.0.113.10/32\n").unwrap_or_else(|e| panic!("{e}"));
        fs::write(&second, "203.0.113.10/32\n").unwrap_or_else(|e| panic!("{e}"));

        let (values, empty_paths) = read_file_sources_impl(&[
            first.to_string_lossy().to_string(),
            second.to_string_lossy().to_string(),
        ])
        .unwrap_or_else(|e| panic!("{e}"));

        assert_eq!(values, vec!["203.0.113.10/32"]);
        assert!(empty_paths.is_empty(), "{empty_paths:?}");
        let _ = fs::remove_file(first);
        let _ = fs::remove_file(second);
    }

    #[test]
    fn file_sources_empty_file_still_flagged_empty() {
        let first = temp_path("file-source-empty-first");
        let second = temp_path("file-source-empty-second");
        fs::write(&first, "203.0.113.10/32\n").unwrap_or_else(|e| panic!("{e}"));
        fs::write(&second, "\n# comment only\n").unwrap_or_else(|e| panic!("{e}"));

        let (values, empty_paths) = read_file_sources_impl(&[
            first.to_string_lossy().to_string(),
            second.to_string_lossy().to_string(),
        ])
        .unwrap_or_else(|e| panic!("{e}"));

        assert_eq!(values, vec!["203.0.113.10/32"]);
        assert_eq!(empty_paths, vec![second.to_string_lossy().to_string()]);
        let _ = fs::remove_file(first);
        let _ = fs::remove_file(second);
    }

    #[test]
    fn file_sources_read_error_is_returned() {
        let path = temp_path("file-source-directory");
        fs::create_dir_all(&path).unwrap_or_else(|e| panic!("{e}"));

        let err = read_file_sources(&[path.to_string_lossy().to_string()]).unwrap_err();

        assert_ne!(err.kind(), io::ErrorKind::NotFound);
        let _ = fs::remove_dir_all(path);
    }

    #[test]
    fn file_sources_disabled_config_returns_empty_without_reading() {
        let config = DynamicWhitelistConfig {
            enabled: false,
            file_sources: vec!["/path/that/does/not/exist".to_string()],
            ..Default::default()
        };

        let sources = file_sources_for_config(&config).unwrap_or_else(|e| panic!("{e}"));

        assert!(sources.is_empty());
    }

    #[test]
    fn same_name_same_domain_dns_failure_reuses_last_good() {
        let config = config_with_domain_name("home", "home.example.com");
        let first = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        );
        let failed = refresh_state_with_resolver(
            &config,
            &first.state,
            |_| Err("mock dns failure".to_string()),
            Utc::now(),
        );

        let state = &failed.state.domains[0];
        assert_eq!(state.domain, "home.example.com");
        assert_eq!(state.current_ips, vec!["203.0.113.10"]);
        assert_eq!(state.last_good_ips, vec!["203.0.113.10"]);
        assert!(state.stale);
        assert!(matches!(
            failed.events[0],
            DynamicWhitelistEvent::ResolveFail {
                using_last_good: true,
                ..
            }
        ));
    }

    #[test]
    fn same_name_domain_change_dns_failure_does_not_reuse_old_last_good() {
        let old_config = config_with_domain_name("home", "old.example.com");
        let old_state = refresh_state_with_resolver(
            &old_config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        )
        .state;
        let new_config = config_with_domain_name("home", "new.example.com");
        let failed = refresh_state_with_resolver(
            &new_config,
            &old_state,
            |_| Err("mock dns failure".to_string()),
            Utc::now(),
        );

        let state = &failed.state.domains[0];
        assert_eq!(state.name, "home");
        assert_eq!(state.domain, "new.example.com");
        assert!(state.current_ips.is_empty());
        assert!(state.last_good_ips.is_empty());
        assert!(state.effective_sources.is_empty());
        assert!(!state.stale);
        assert!(failed.events.iter().any(|event| matches!(
            event,
            DynamicWhitelistEvent::StalePruned {
                name,
                old_domain,
                new_domain
            } if name == "home"
                && old_domain == "old.example.com"
                && new_domain == "new.example.com"
        )));
        assert!(failed.events.iter().any(|event| matches!(
            event,
            DynamicWhitelistEvent::ResolveFail {
                using_last_good: false,
                ..
            }
        )));
        assert!(!failed.state.domains.iter().any(|state| {
            state.domain == "old.example.com"
                || state.current_ips.contains(&"203.0.113.10".to_string())
        }));
    }

    #[test]
    fn dns_failure_does_not_reuse_last_good_from_disabled_ip_family() {
        let old_config = config_with_domain_name("home", "home.example.com");
        let old_state = refresh_state_with_resolver(
            &old_config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        )
        .state;
        let mut new_config = config_with_domain_name("home", "home.example.com");
        new_config.resolve_ipv4 = false;
        new_config.resolve_ipv6 = true;

        let failed = refresh_state_with_resolver(
            &new_config,
            &old_state,
            |_| Err("mock dns failure".to_string()),
            Utc::now(),
        );

        let state = &failed.state.domains[0];
        assert!(state.current_ips.is_empty());
        assert!(state.last_good_ips.is_empty());
        assert!(state.effective_sources.is_empty());
        assert!(!state.stale);
        assert!(failed.events.iter().any(|event| matches!(
            event,
            DynamicWhitelistEvent::ResolveFail {
                using_last_good: false,
                ..
            }
        )));
    }

    #[test]
    fn same_name_domain_change_dns_success_writes_new_last_good() {
        let old_config = config_with_domain_name("home", "old.example.com");
        let old_state = refresh_state_with_resolver(
            &old_config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        )
        .state;
        let new_config = config_with_domain_name("home", "new.example.com");
        let refreshed = refresh_state_with_resolver(
            &new_config,
            &old_state,
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))]),
            Utc::now(),
        );

        let state = &refreshed.state.domains[0];
        assert_eq!(state.name, "home");
        assert_eq!(state.domain, "new.example.com");
        assert_eq!(state.current_ips, vec!["198.51.100.20"]);
        assert_eq!(state.last_good_ips, vec!["198.51.100.20"]);
        assert_eq!(state.effective_sources, vec!["198.51.100.20"]);
        assert!(!state.current_ips.contains(&"203.0.113.10".to_string()));
        assert!(refreshed.events.iter().any(|event| matches!(
            event,
            DynamicWhitelistEvent::StalePruned {
                name,
                old_domain,
                new_domain
            } if name == "home"
                && old_domain == "old.example.com"
                && new_domain == "new.example.com"
        )));
    }

    #[test]
    fn prune_removes_same_name_domain_mismatch() {
        let config = config_with_domain_name("home", "new.example.com");
        let mut state = DynamicWhitelistState {
            domains: vec![DynamicWhitelistDomainState {
                name: "home".to_string(),
                domain: "old.example.com".to_string(),
                last_good_ips: vec!["203.0.113.10".to_string()],
                current_ips: vec!["203.0.113.10".to_string()],
                raw_ips: vec!["203.0.113.10".to_string()],
                effective_sources: vec!["203.0.113.10".to_string()],
                cidr_expand_ipv4: 32,
                resolved_at: None,
                stale: false,
                error: None,
                ipv4: true,
                ipv6: false,
            }],
        };

        let pruned = state.prune_for_config(&config);
        assert!(pruned.changed);
        assert_eq!(pruned.removed, 1);
        assert!(state.domains.is_empty());
    }

    #[test]
    fn domain_change_success_keeps_exact_ipv4_when_expand_disabled() {
        let old_config = config_with_domain_name("home", "old.example.com");
        let old_state = refresh_state_with_resolver(
            &old_config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        )
        .state;
        let mut new_config = config_with_domain_name("home", "new.example.com");
        new_config.cidr_expand_ipv4 = 32;

        let refreshed = refresh_state_with_resolver(
            &new_config,
            &old_state,
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))]),
            Utc::now(),
        );

        assert_eq!(
            refreshed.state.domains[0].effective_sources,
            vec!["198.51.100.20"]
        );
        assert_eq!(refreshed.state.domains[0].cidr_expand_ipv4, 32);
    }

    #[test]
    fn domain_change_success_expands_only_new_domain_ipv4_to_24() {
        let old_config = config_with_domain_name("home", "old.example.com");
        let old_state = refresh_state_with_resolver(
            &old_config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        )
        .state;
        let mut new_config = config_with_domain_name("home", "new.example.com");
        new_config.cidr_expand_ipv4 = 24;

        let refreshed = refresh_state_with_resolver(
            &new_config,
            &old_state,
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))]),
            Utc::now(),
        );

        assert_eq!(
            refreshed.state.domains[0].effective_sources,
            vec!["198.51.100.0/24"]
        );
        assert_eq!(refreshed.state.domains[0].cidr_expand_ipv4, 24);
        assert!(
            !refreshed.state.domains[0]
                .effective_sources
                .contains(&"203.0.113.0/24".to_string())
        );
    }

    #[test]
    fn refresh_success_updates_current_ips_and_state() {
        let config = config_with_domain();
        let result = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        );
        assert_eq!(result.state.domains[0].current_ips, vec!["203.0.113.10"]);
        assert_eq!(result.state.domains[0].last_good_ips, vec!["203.0.113.10"]);
        assert!(!result.state.domains[0].stale);
        assert!(matches!(
            result.events[0],
            DynamicWhitelistEvent::ResolveSuccess { changed: true, .. }
        ));
    }

    #[test]
    fn success_replaces_old_ips_without_accumulating_history() {
        let config = config_with_domain();
        let first = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        );
        let second = refresh_state_with_resolver(
            &config,
            &first.state,
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))]),
            Utc::now(),
        );
        assert_eq!(second.state.domains[0].current_ips, vec!["203.0.113.20"]);
        assert_eq!(second.state.domains[0].last_good_ips, vec!["203.0.113.20"]);
        assert!(
            !second.state.domains[0]
                .current_ips
                .contains(&"203.0.113.10".to_string())
        );
    }

    #[test]
    fn dns_failure_with_last_good_keeps_stale_ips() {
        let config = config_with_domain();
        let first = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            Utc::now(),
        );
        let failed = refresh_state_with_resolver(
            &config,
            &first.state,
            |_| Err("mock dns failure".to_string()),
            Utc::now(),
        );
        let state = &failed.state.domains[0];
        assert_eq!(state.current_ips, vec!["203.0.113.10"]);
        assert_eq!(state.last_good_ips, vec!["203.0.113.10"]);
        assert!(state.stale);
        assert_eq!(state.error.as_deref(), Some("mock dns failure"));
        assert!(matches!(
            failed.events[0],
            DynamicWhitelistEvent::ResolveFail {
                using_last_good: true,
                ..
            }
        ));
    }

    #[test]
    fn dns_failure_without_last_good_produces_no_whitelist_ip() {
        let config = config_with_domain();
        let failed = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Err("mock dns failure".to_string()),
            Utc::now(),
        );
        let state = &failed.state.domains[0];
        assert!(state.current_ips.is_empty());
        assert!(state.last_good_ips.is_empty());
        assert!(!state.stale);
    }

    #[test]
    fn corrupted_state_file_loads_empty_without_panic() {
        let path = temp_path("corrupt");
        fs::write(&path, "{not-json").unwrap();
        let state = DynamicWhitelistState::load(path.to_str().unwrap());
        assert!(state.domains.is_empty());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn state_write_failure_returns_error_without_panic() {
        let state = DynamicWhitelistState::default();
        let result = state.save("/proc/self/dynamic-whitelist-state.json");
        assert!(result.is_err());
    }

    #[test]
    fn current_ips_respect_enabled_flags_and_sort_dedup() {
        let mut config = config_with_domain();
        config.domains.push(DynamicWhitelistDomainConfig {
            name: "phone".to_string(),
            domain: "phone.example.com".to_string(),
            enabled: false,
        });
        let state = DynamicWhitelistState {
            domains: vec![
                DynamicWhitelistDomainState {
                    name: "home".to_string(),
                    domain: "home.example.com".to_string(),
                    last_good_ips: vec![],
                    current_ips: vec!["203.0.113.2".to_string(), "203.0.113.1".to_string()],
                    raw_ips: vec!["203.0.113.2".to_string(), "203.0.113.1".to_string()],
                    effective_sources: vec!["203.0.113.1".to_string(), "203.0.113.2".to_string()],
                    cidr_expand_ipv4: 32,
                    resolved_at: None,
                    stale: false,
                    error: None,
                    ipv4: true,
                    ipv6: false,
                },
                DynamicWhitelistDomainState {
                    name: "phone".to_string(),
                    domain: "phone.example.com".to_string(),
                    last_good_ips: vec![],
                    current_ips: vec!["198.51.100.1".to_string()],
                    raw_ips: vec!["198.51.100.1".to_string()],
                    effective_sources: vec!["198.51.100.1".to_string()],
                    cidr_expand_ipv4: 32,
                    resolved_at: None,
                    stale: false,
                    error: None,
                    ipv4: true,
                    ipv6: false,
                },
            ],
        };
        assert_eq!(
            current_ips_for_config(&config, &state),
            vec!["203.0.113.1", "203.0.113.2"]
        );
    }

    #[test]
    fn cached_sources_respect_current_family_and_fallback_settings() {
        let mut config = config_with_domain();
        config.resolve_ipv6 = true;
        config.cidr_expand_ipv4 = 24;
        let state = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| {
                Ok(vec![
                    "203.0.113.7".parse().unwrap(),
                    "2001:db8::7".parse().unwrap(),
                ])
            },
            Utc::now(),
        )
        .state;

        config.resolve_ipv4 = false;
        assert_eq!(current_ips_for_config(&config, &state), vec!["2001:db8::7"]);
        assert_eq!(
            effective_sources_for_config(&config, &state),
            vec!["2001:db8::7"]
        );
        config.resolve_ipv4 = true;
        config.resolve_ipv6 = false;
        assert_eq!(
            effective_sources_for_config(&config, &state),
            vec!["203.0.113.0/24"]
        );

        let stale = refresh_state_with_resolver(
            &config,
            &state,
            |_| Err("mock dns failure".to_string()),
            Utc::now(),
        )
        .state;
        assert!(stale.domains[0].stale);
        assert_eq!(
            effective_sources_for_config(&config, &stale),
            vec!["203.0.113.0/24"]
        );
        config.use_last_good_on_dns_failure = false;
        assert!(current_ips_for_config(&config, &stale).is_empty());
        assert!(effective_sources_for_config(&config, &stale).is_empty());
    }

    #[test]
    fn ipv6_records_are_ignored_by_default() {
        let config = config_with_domain();
        let failed = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]),
            Utc::now(),
        );
        assert!(failed.state.domains[0].current_ips.is_empty());
        assert!(
            failed.state.domains[0]
                .error
                .as_deref()
                .unwrap()
                .contains("A 记录")
        );
    }

    #[test]
    fn validates_domain_names() {
        assert!(validate_dynamic_whitelist_domain("home.example.com").is_ok());
        assert!(validate_dynamic_whitelist_domain("bad domain.example").is_err());
        assert!(validate_dynamic_whitelist_domain("https://example.com").is_err());
        assert!(validate_dynamic_whitelist_domain("-bad.example.com").is_err());
    }

    #[test]
    fn expand_effective_sources_keeps_exact_ipv4_when_32() {
        let sources = expand_effective_sources(&["1.2.3.4".to_string()], 32);
        assert_eq!(sources, vec!["1.2.3.4"]);
    }

    #[test]
    fn expand_effective_sources_expands_ipv4_to_24() {
        let sources = expand_effective_sources(&["1.2.3.4".to_string()], 24);
        assert_eq!(sources, vec!["1.2.3.0/24"]);
    }

    #[test]
    fn expand_effective_sources_dedupes_same_24_network() {
        let sources = expand_effective_sources(&["1.2.3.4".to_string(), "1.2.3.9".to_string()], 24);
        assert_eq!(sources, vec!["1.2.3.0/24"]);
    }

    #[test]
    fn expand_effective_sources_keeps_different_24_networks() {
        let sources = expand_effective_sources(&["1.2.3.4".to_string(), "5.6.7.8".to_string()], 24);
        assert_eq!(sources, vec!["1.2.3.0/24", "5.6.7.0/24"]);
    }

    #[test]
    fn expand_effective_sources_ipv6_kept_as_is() {
        let sources = expand_effective_sources(&["2001:db8::1".to_string()], 24);
        assert_eq!(sources, vec!["2001:db8::1"]);
    }

    #[test]
    fn refresh_success_records_effective_sources_for_24() {
        let mut config = config_with_domain();
        config.cidr_expand_ipv4 = 24;
        let result = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]),
            Utc::now(),
        );
        let state = &result.state.domains[0];
        assert_eq!(state.raw_ips, vec!["1.2.3.4"]);
        assert_eq!(state.effective_sources, vec!["1.2.3.0/24"]);
        assert_eq!(state.cidr_expand_ipv4, 24);
    }

    #[test]
    fn refresh_change_event_uses_effective_sources_delta() {
        let mut config = config_with_domain();
        config.cidr_expand_ipv4 = 24;
        let first = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]),
            Utc::now(),
        );
        // Different raw IP but same /24 — should NOT emit Change (effective_sources equal).
        let same_net = refresh_state_with_resolver(
            &config,
            &first.state,
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 99))]),
            Utc::now(),
        );
        assert!(
            !same_net
                .events
                .iter()
                .any(|event| matches!(event, DynamicWhitelistEvent::Change { .. }))
        );
        // Different /24 — Change should fire.
        let other_net = refresh_state_with_resolver(
            &config,
            &same_net.state,
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))]),
            Utc::now(),
        );
        let change = other_net
            .events
            .iter()
            .find(|event| matches!(event, DynamicWhitelistEvent::Change { .. }))
            .expect("/24 network change should emit Change event");
        let DynamicWhitelistEvent::Change {
            old_effective_sources,
            new_effective_sources,
            cidr_expand_ipv4,
            ..
        } = change
        else {
            unreachable!()
        };
        assert_eq!(old_effective_sources, &vec!["1.2.3.0/24".to_string()]);
        assert_eq!(new_effective_sources, &vec!["5.6.7.0/24".to_string()]);
        assert_eq!(*cidr_expand_ipv4, 24);
    }

    #[test]
    fn old_state_without_effective_sources_loads_and_recomputes() {
        // Old state shape: no raw_ips / effective_sources / cidr_expand_ipv4 keys.
        let path = temp_path("legacy");
        let body = r#"{
  "domains": [
    {
      "name": "home",
      "domain": "home.example.com",
      "last_good_ips": ["1.2.3.4"],
      "current_ips": ["1.2.3.4"],
      "resolved_at": null,
      "stale": false,
      "error": null,
      "ipv4": true,
      "ipv6": false
    }
  ]
}"#;
        fs::write(&path, body).unwrap();
        let loaded = DynamicWhitelistState::load(path.to_str().unwrap());
        assert_eq!(loaded.domains.len(), 1);
        assert!(loaded.domains[0].effective_sources.is_empty());
        assert_eq!(loaded.domains[0].cidr_expand_ipv4, 0);

        // With cidr_expand_ipv4=24, effective_sources_for_config should re-expand
        // from current_ips even when the persisted effective_sources is empty.
        let mut config = config_with_domain();
        config.cidr_expand_ipv4 = 24;
        let sources = effective_sources_for_config(&config, &loaded);
        assert_eq!(sources, vec!["1.2.3.0/24"]);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn switching_from_32_to_24_recomputes_effective_sources_on_next_refresh() {
        let mut config = config_with_domain();
        config.cidr_expand_ipv4 = 32;
        let first = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]),
            Utc::now(),
        );
        assert_eq!(first.state.domains[0].effective_sources, vec!["1.2.3.4"]);

        config.cidr_expand_ipv4 = 24;
        let second = refresh_state_with_resolver(
            &config,
            &first.state,
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]),
            Utc::now(),
        );
        assert_eq!(
            second.state.domains[0].effective_sources,
            vec!["1.2.3.0/24"]
        );
        assert_eq!(second.state.domains[0].cidr_expand_ipv4, 24);
    }

    #[test]
    fn effective_sources_view_recomputes_when_mode_differs_from_state() {
        let state = DynamicWhitelistDomainState {
            name: "home".to_string(),
            domain: "home.example.com".to_string(),
            last_good_ips: vec!["1.2.3.4".to_string()],
            current_ips: vec!["1.2.3.4".to_string()],
            raw_ips: vec!["1.2.3.4".to_string()],
            effective_sources: vec!["1.2.3.4".to_string()],
            cidr_expand_ipv4: 32,
            resolved_at: None,
            stale: false,
            error: None,
            ipv4: true,
            ipv6: false,
        };
        // Config wants /24 but state still records /32 — view should re-expand.
        let view = effective_sources_view(&state, 24);
        assert_eq!(view, vec!["1.2.3.0/24"]);
    }

    #[test]
    fn dns_failure_keeps_effective_sources_under_24() {
        let mut config = config_with_domain();
        config.cidr_expand_ipv4 = 24;
        let first = refresh_state_with_resolver(
            &config,
            &DynamicWhitelistState::default(),
            |_| Ok(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]),
            Utc::now(),
        );
        let failed = refresh_state_with_resolver(
            &config,
            &first.state,
            |_| Err("mock dns failure".to_string()),
            Utc::now(),
        );
        let state = &failed.state.domains[0];
        assert_eq!(state.effective_sources, vec!["1.2.3.0/24"]);
        assert!(state.stale);
    }
}
