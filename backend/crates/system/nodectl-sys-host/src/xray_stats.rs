use nodectl_contracts::ports::{CommandSpec, ProcessRunner};
use nodectl_kernel::{
    DomainError, ErrorCode,
    fs_atomic::{atomic_write, check_private, private_dir},
    lock::FileLockGuard,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const DEFAULT_XRAY_API_SERVER: &str = "127.0.0.1:10085";
pub const XRAY_STATS_TIMEOUT_SECS: u64 = 5;
pub const DEVICE_ONLINE_WINDOW_SECS: u64 = 60;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn default_xray_binary() -> String {
    for candidate in ["/usr/local/bin/xray", "/usr/bin/xray"] {
        if Path::new(candidate).is_file() {
            return candidate.to_owned();
        }
    }
    "/usr/local/bin/xray".to_owned()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficResetPeriod {
    #[default]
    None,
    Daily,
    Weekly,
    Monthly,
}

impl TrafficResetPeriod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Ok(Self::None),
            "daily" => Ok(Self::Daily),
            "weekly" => Ok(Self::Weekly),
            "monthly" => Ok(Self::Monthly),
            other => Err(DomainError::validation(format!(
                "unsupported traffic reset period `{other}` (expected none|daily|weekly|monthly)"
            ))),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficCounter {
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default)]
    pub down_bytes: u64,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceTrafficCounter {
    #[serde(default)]
    pub up_bytes: u64,
    #[serde(default)]
    pub down_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_active_at: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficLedger {
    pub inbounds: BTreeMap<String, TrafficCounter>,
    pub outbounds: BTreeMap<String, TrafficCounter>,
    pub devices: BTreeMap<String, DeviceTrafficCounter>,
    pub reset_period: TrafficResetPeriod,
    pub last_reset_at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XrayStatsDelta {
    pub inbounds: BTreeMap<String, (u64, u64)>,
    pub outbounds: BTreeMap<String, (u64, u64)>,
    pub devices: BTreeMap<String, (u64, u64, bool)>,
}

impl XrayStatsDelta {
    pub fn is_empty(&self) -> bool {
        self.inbounds.is_empty() && self.outbounds.is_empty() && self.devices.is_empty()
    }
}

pub fn is_device_online(last_active_at: Option<u64>, now: u64) -> bool {
    last_active_at.is_some_and(|ts| now.saturating_sub(ts) <= DEVICE_ONLINE_WINDOW_SECS)
}

fn parse_proto_int64(value: Option<&Value>) -> u64 {
    match value {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_i64().map(|v| v.max(0) as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .ok()
            .map(|v| v.max(0) as u64)
            .unwrap_or(0),
        _ => 0,
    }
}

fn normalize_inbound_tag(tag: &str) -> Option<&str> {
    match tag {
        "api" | "" => None,
        "vless-reality-ipv6" => Some("vless-reality"),
        other => Some(other),
    }
}

/// Parse Xray `api statsquery` protojson output:
/// `{ "stat": [ { "name": "inbound>>>vless-xhttp>>>traffic>>>uplink", "value": "1176" } ] }`.
///
/// Protobuf `int64` may serialize as a JSON string, a JSON number, or be omitted when zero.
pub fn parse_xray_statsquery_json(raw: &[u8]) -> XrayStatsDelta {
    let mut delta = XrayStatsDelta::default();
    if raw.is_empty() {
        return delta;
    }
    let Ok(root) = serde_json::from_slice::<Value>(raw) else {
        return delta;
    };
    let Some(items) = root.get("stat").and_then(Value::as_array) else {
        return delta;
    };

    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let val = parse_proto_int64(item.get("value"));
        let parts: Vec<&str> = name.split(">>>").collect();
        match parts.as_slice() {
            ["inbound", tag, "traffic", dir] => {
                let Some(norm_tag) = normalize_inbound_tag(tag) else {
                    continue;
                };
                if val == 0 {
                    continue;
                }
                let entry = delta.inbounds.entry(norm_tag.to_owned()).or_default();
                match *dir {
                    "uplink" => entry.0 = entry.0.saturating_add(val),
                    "downlink" => entry.1 = entry.1.saturating_add(val),
                    _ => {}
                }
            }
            ["outbound", tag, "traffic", dir] => {
                if tag.is_empty() || *tag == "api" || val == 0 {
                    continue;
                }
                let entry = delta.outbounds.entry((*tag).to_owned()).or_default();
                match *dir {
                    "uplink" => entry.0 = entry.0.saturating_add(val),
                    "downlink" => entry.1 = entry.1.saturating_add(val),
                    _ => {}
                }
            }
            ["user", user_key, "traffic", dir] => {
                let Some(key) = normalize_user_key(user_key) else {
                    continue;
                };
                if val == 0 {
                    continue;
                }
                let entry = delta.devices.entry(key).or_default();
                match *dir {
                    "uplink" => {
                        entry.0 = entry.0.saturating_add(val);
                        entry.2 = true;
                    }
                    "downlink" => {
                        entry.1 = entry.1.saturating_add(val);
                        entry.2 = true;
                    }
                    _ => {}
                }
            }
            ["user", user_key, "online"] => {
                let Some(key) = normalize_user_key(user_key) else {
                    continue;
                };
                if val > 0 {
                    let entry = delta.devices.entry(key).or_default();
                    entry.2 = true;
                }
            }
            _ => {}
        }
    }

    delta
}

fn normalize_user_key(raw: &str) -> Option<String> {
    if let Some(uuid) = raw.strip_prefix("device:") {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    } else if raw.starts_with("node-default:") {
        Some(raw.to_owned())
    } else {
        None
    }
}

/// Query Xray's built-in `api statsquery --server=... -reset` via argv-only `ProcessRunner`.
///
/// Gracefully returns an empty delta when the Xray binary is absent, timed out, or the
/// StatsService API port is not yet listening (e.g., on Windows or pre-v6 snapshots).
pub fn query_xray_stats_delta(
    runner: &dyn ProcessRunner,
    xray_binary: &str,
    api_server: &str,
) -> XrayStatsDelta {
    let spec = CommandSpec::new(
        xray_binary,
        [
            "api",
            "statsquery",
            &format!("--server={api_server}"),
            "-reset",
        ],
    )
    .with_timeout(Duration::from_secs(XRAY_STATS_TIMEOUT_SECS))
    .with_allow_non_zero(true);

    let Ok(output) = runner.run(&spec) else {
        return XrayStatsDelta::default();
    };
    if output.exit_code != 0 {
        return XrayStatsDelta::default();
    }
    parse_xray_statsquery_json(&output.stdout)
}

fn stats_path(state_dir: &Path) -> PathBuf {
    state_dir.join("admin").join("traffic-stats.json")
}

fn stats_lock_path(state_dir: &Path) -> PathBuf {
    state_dir.join("admin").join("traffic-stats.lock")
}

/// Convert days since Unix epoch (1970-01-01) into UTC `(year, month)` using Howard Hinnant's
/// civil-from-days algorithm (zero external date crates).
fn unix_secs_to_utc_year_month(ts: u64) -> (i64, u32) {
    let z = (ts / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = y + i64::from(m <= 2);
    (year, m)
}

pub fn period_boundary_passed(period: TrafficResetPeriod, last_reset_at: u64, now: u64) -> bool {
    if last_reset_at == 0 || now <= last_reset_at {
        return false;
    }
    match period {
        TrafficResetPeriod::None => false,
        TrafficResetPeriod::Daily => (now / 86_400) > (last_reset_at / 86_400),
        // Unix epoch 1970-01-01 was Thursday (+3 days aligns week boundary to ISO Monday 00:00 UTC).
        TrafficResetPeriod::Weekly => {
            ((now + 3 * 86_400) / (7 * 86_400)) > ((last_reset_at + 3 * 86_400) / (7 * 86_400))
        }
        TrafficResetPeriod::Monthly => {
            unix_secs_to_utc_year_month(now) != unix_secs_to_utc_year_month(last_reset_at)
        }
    }
}

fn apply_period_reset_if_due(ledger: &mut TrafficLedger, now: u64) -> bool {
    if ledger.last_reset_at == 0 {
        ledger.last_reset_at = now;
        return false;
    }
    if period_boundary_passed(ledger.reset_period, ledger.last_reset_at, now) {
        ledger.inbounds.clear();
        ledger.outbounds.clear();
        ledger.devices.clear();
        ledger.last_reset_at = now;
        return true;
    }
    false
}

fn read_ledger_unlocked(state_dir: &Path) -> TrafficLedger {
    let path = stats_path(state_dir);
    if !path.is_file() || check_private(&path, false).is_err() {
        return TrafficLedger::default();
    }
    fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<TrafficLedger>(&bytes).ok())
        .unwrap_or_default()
}

fn write_ledger_unlocked(state_dir: &Path, ledger: &TrafficLedger) -> Result<(), DomainError> {
    private_dir(state_dir)?;
    let dir = state_dir.join("admin");
    private_dir(&dir)?;
    let bytes = serde_json::to_vec_pretty(ledger).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "encode traffic-stats.json").with_source(e)
    })?;
    atomic_write(&stats_path(state_dir), &bytes)
}

/// Best-effort read of the persisted cumulative traffic ledger (returns empty default if absent).
pub fn load_traffic_ledger(state_dir: &Path) -> TrafficLedger {
    read_ledger_unlocked(state_dir)
}

/// Apply an already-collected delta into the persisted ledger atomically under `traffic-stats.lock`.
pub fn accumulate_traffic_delta_at(
    state_dir: &Path,
    delta: &XrayStatsDelta,
    now: u64,
) -> Result<TrafficLedger, DomainError> {
    private_dir(state_dir)?;
    let dir = state_dir.join("admin");
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&stats_lock_path(state_dir), None)?;
    let mut ledger = read_ledger_unlocked(state_dir);
    let was_reset = apply_period_reset_if_due(&mut ledger, now);

    if delta.is_empty() && !was_reset {
        return Ok(ledger);
    }

    for (tag, &(up, down)) in &delta.inbounds {
        let entry = ledger.inbounds.entry(tag.clone()).or_default();
        entry.up_bytes = entry.up_bytes.saturating_add(up);
        entry.down_bytes = entry.down_bytes.saturating_add(down);
        entry.updated_at = now;
    }
    for (tag, &(up, down)) in &delta.outbounds {
        let entry = ledger.outbounds.entry(tag.clone()).or_default();
        entry.up_bytes = entry.up_bytes.saturating_add(up);
        entry.down_bytes = entry.down_bytes.saturating_add(down);
        entry.updated_at = now;
    }
    for (dev_key, &(up, down, active)) in &delta.devices {
        let entry = ledger.devices.entry(dev_key.clone()).or_default();
        entry.up_bytes = entry.up_bytes.saturating_add(up);
        entry.down_bytes = entry.down_bytes.saturating_add(down);
        if active || up > 0 || down > 0 {
            entry.last_active_at = Some(now);
        }
    }

    write_ledger_unlocked(state_dir, &ledger)?;
    Ok(ledger)
}

/// Query Xray stats and atomically accumulate the delta into `state_dir/admin/traffic-stats.json`.
pub fn collect_and_accumulate_xray_stats(
    state_dir: &Path,
    runner: &dyn ProcessRunner,
    xray_binary: &str,
    api_server: &str,
) -> Result<TrafficLedger, DomainError> {
    let delta = query_xray_stats_delta(runner, xray_binary, api_server);
    accumulate_traffic_delta_at(state_dir, &delta, now_secs())
}

/// Reset traffic counters for a scope (`all`, `inbound:<tag>`, `outbound:<tag>`, `device:<uuid>`),
/// an explicit list of device UUIDs, and/or update the automatic `reset_period`.
pub fn reset_traffic_stats(
    state_dir: &Path,
    scope: Option<&str>,
    reset_period: Option<TrafficResetPeriod>,
    device_ids: Option<&[String]>,
) -> Result<TrafficLedger, DomainError> {
    private_dir(state_dir)?;
    let dir = state_dir.join("admin");
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&stats_lock_path(state_dir), None)?;
    let mut ledger = read_ledger_unlocked(state_dir);
    let now = now_secs();

    if let Some(period) = reset_period {
        ledger.reset_period = period;
        if ledger.last_reset_at == 0 {
            ledger.last_reset_at = now;
        }
    }

    if let Some(ids) = device_ids {
        for raw_id in ids {
            let key = raw_id.strip_prefix("device:").unwrap_or(raw_id).trim();
            ledger.devices.remove(key);
        }
    }

    if let Some(raw_scope) = scope.map(str::trim).filter(|s| !s.is_empty()) {
        if raw_scope == "all" {
            ledger.inbounds.clear();
            ledger.outbounds.clear();
            ledger.devices.clear();
            ledger.last_reset_at = now;
        } else if let Some(tag) = raw_scope.strip_prefix("inbound:") {
            let norm = normalize_inbound_tag(tag.trim()).unwrap_or(tag.trim());
            ledger.inbounds.remove(norm);
        } else if let Some(tag) = raw_scope.strip_prefix("outbound:") {
            ledger.outbounds.remove(tag.trim());
        } else if let Some(dev) = raw_scope.strip_prefix("device:") {
            ledger.devices.remove(dev.trim());
        } else {
            return Err(DomainError::validation(format!(
                "unsupported traffic reset scope `{raw_scope}` (expected all|inbound:<tag>|outbound:<tag>|device:<uuid>)"
            )));
        }
    }

    write_ledger_unlocked(state_dir, &ledger)?;
    Ok(ledger)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::ports::CommandOutput;

    struct StubRunner {
        stdout: Vec<u8>,
        exit_code: i32,
    }

    impl ProcessRunner for StubRunner {
        fn run(&self, _spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
            Ok(CommandOutput {
                exit_code: self.exit_code,
                stdout: self.stdout.clone(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn parses_protojson_string_number_omitted_and_merges_reality_ipv6() {
        let raw = br#"{
            "stat": [
                { "name": "inbound>>>vless-xhttp>>>traffic>>>uplink", "value": "1176" },
                { "name": "inbound>>>vless-xhttp>>>traffic>>>downlink", "value": 2048 },
                { "name": "inbound>>>vless-reality>>>traffic>>>uplink", "value": "100" },
                { "name": "inbound>>>vless-reality-ipv6>>>traffic>>>uplink", "value": 250 },
                { "name": "inbound>>>vless-reality-ipv6>>>traffic>>>downlink" },
                { "name": "inbound>>>api>>>traffic>>>uplink", "value": "99999" },
                { "name": "outbound>>>direct>>>traffic>>>downlink", "value": "4096" },
                { "name": "user>>>device:11111111-1111-1111-1111-111111111111>>>traffic>>>uplink", "value": "512" },
                { "name": "user>>>device:11111111-1111-1111-1111-111111111111>>>traffic>>>downlink", "value": 1024 },
                { "name": "user>>>device:22222222-2222-2222-2222-222222222222>>>online", "value": "1" },
                { "name": "user>>>node-default:xhttp>>>traffic>>>uplink", "value": "333" }
            ]
        }"#;

        let delta = parse_xray_statsquery_json(raw);
        assert_eq!(delta.inbounds.get("vless-xhttp"), Some(&(1176, 2048)));
        assert_eq!(delta.inbounds.get("vless-reality"), Some(&(350, 0)));
        assert!(!delta.inbounds.contains_key("vless-reality-ipv6"));
        assert!(!delta.inbounds.contains_key("api"));
        assert_eq!(delta.outbounds.get("direct"), Some(&(0, 4096)));
        assert_eq!(
            delta.devices.get("11111111-1111-1111-1111-111111111111"),
            Some(&(512, 1024, true))
        );
        assert_eq!(
            delta.devices.get("22222222-2222-2222-2222-222222222222"),
            Some(&(0, 0, true))
        );
        assert_eq!(
            delta.devices.get("node-default:xhttp"),
            Some(&(333, 0, true))
        );
    }

    #[test]
    fn accumulates_persists_resets_and_auto_resets_on_period_boundary() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path();
        let runner = StubRunner {
            stdout: br#"{"stat":[
                {"name":"inbound>>>vless-xhttp>>>traffic>>>uplink","value":"1000"},
                {"name":"user>>>device:aaaa>>>traffic>>>downlink","value":500}
            ]}"#
            .to_vec(),
            exit_code: 0,
        };

        let l1 =
            collect_and_accumulate_xray_stats(state_dir, &runner, "xray", DEFAULT_XRAY_API_SERVER)
                .unwrap();
        assert_eq!(l1.inbounds["vless-xhttp"].up_bytes, 1000);
        assert_eq!(l1.devices["aaaa"].down_bytes, 500);
        assert!(l1.devices["aaaa"].last_active_at.is_some());

        let l2 =
            collect_and_accumulate_xray_stats(state_dir, &runner, "xray", DEFAULT_XRAY_API_SERVER)
                .unwrap();
        assert_eq!(l2.inbounds["vless-xhttp"].up_bytes, 2000);
        assert_eq!(l2.devices["aaaa"].down_bytes, 1000);

        // Reset specific device and set Daily period
        let l3 = reset_traffic_stats(
            state_dir,
            Some("device:aaaa"),
            Some(TrafficResetPeriod::Daily),
            None,
        )
        .unwrap();
        assert!(!l3.devices.contains_key("aaaa"));
        assert_eq!(l3.inbounds["vless-xhttp"].up_bytes, 2000);
        assert_eq!(l3.reset_period, TrafficResetPeriod::Daily);

        // Simulate next UTC day -> auto-resets counters!
        let next_day = l3.last_reset_at + 86_400;
        let l4 =
            accumulate_traffic_delta_at(state_dir, &XrayStatsDelta::default(), next_day).unwrap();
        assert!(l4.inbounds.is_empty());
        assert_eq!(l4.last_reset_at, next_day);
    }

    #[test]
    fn period_boundary_detection_daily_weekly_monthly() {
        // 2026-01-31 23:59:59 UTC = 1769903999, 2026-02-01 00:00:00 UTC = 1769904000
        let jan_31 = 1_769_903_999u64;
        let feb_01 = 1_769_904_000u64;
        assert!(period_boundary_passed(
            TrafficResetPeriod::Daily,
            jan_31,
            feb_01
        ));
        assert!(period_boundary_passed(
            TrafficResetPeriod::Monthly,
            jan_31,
            feb_01
        ));
        assert!(!period_boundary_passed(
            TrafficResetPeriod::Monthly,
            feb_01,
            feb_01 + 86_400
        ));
        assert!(!period_boundary_passed(
            TrafficResetPeriod::None,
            jan_31,
            feb_01 + 10_000_000
        ));
    }
}
