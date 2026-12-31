use nodectl_contracts::ports::{
    CommandSpec, DeviceTrafficEntry, ProcessRunner, TrafficCounterEntry, TrafficLedgerView,
    TrafficMeterPort,
};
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
    sync::Arc,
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

/// Persisted last-observed raw cumulative Xray counters for crash-safe monotonic diffing.
///
/// Never cleared on logical traffic resets so post-reset polls only count newly transferred bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficRawBaseline {
    pub inbounds: BTreeMap<String, (u64, u64)>,
    pub outbounds: BTreeMap<String, (u64, u64)>,
    pub devices: BTreeMap<String, (u64, u64)>,
}

impl TrafficRawBaseline {
    pub fn is_empty(&self) -> bool {
        self.inbounds.is_empty() && self.outbounds.is_empty() && self.devices.is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrafficLedger {
    pub inbounds: BTreeMap<String, TrafficCounter>,
    pub outbounds: BTreeMap<String, TrafficCounter>,
    pub devices: BTreeMap<String, DeviceTrafficCounter>,
    pub reset_period: TrafficResetPeriod,
    pub last_reset_at: u64,
    #[serde(default, skip_serializing_if = "TrafficRawBaseline::is_empty")]
    pub last_raw: TrafficRawBaseline,
}

impl TrafficLedger {
    pub fn to_view(&self, now: u64) -> TrafficLedgerView {
        TrafficLedgerView {
            inbounds: self
                .inbounds
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        TrafficCounterEntry {
                            up_bytes: v.up_bytes,
                            down_bytes: v.down_bytes,
                            updated_at: v.updated_at,
                        },
                    )
                })
                .collect(),
            outbounds: self
                .outbounds
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        TrafficCounterEntry {
                            up_bytes: v.up_bytes,
                            down_bytes: v.down_bytes,
                            updated_at: v.updated_at,
                        },
                    )
                })
                .collect(),
            devices: self
                .devices
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        DeviceTrafficEntry {
                            up_bytes: v.up_bytes,
                            down_bytes: v.down_bytes,
                            last_active_at: v.last_active_at,
                            online: is_device_online(v.last_active_at, now),
                        },
                    )
                })
                .collect(),
            reset_period: self.reset_period.as_str().to_owned(),
            last_reset_at: self.last_reset_at,
        }
    }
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

/// Crash-safe monotonic counter delta: when `cur >= prev`, returns `cur - prev`;
/// when `cur < prev` (Xray restarted and reset its in-memory counters), returns `cur`.
#[inline]
pub const fn monotonic_counter_delta(prev: u64, cur: u64) -> u64 {
    if cur >= prev { cur - prev } else { cur }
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

fn normalize_inbound_tag<'a>(
    tag: &'a str,
    aliases: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    match tag {
        "api" | "" => None,
        other => {
            if let Some(mapped) = aliases.get(other) {
                return Some(mapped.as_str());
            }
            Some(other.strip_suffix("-ipv6").unwrap_or(other))
        }
    }
}

/// Parse Xray `api statsquery` protojson output with optional caller-provided inbound tag aliases.
///
/// Protobuf `int64` may serialize as a JSON string, a JSON number, or be omitted when zero.
pub fn parse_xray_statsquery_json_with_aliases(
    raw: &[u8],
    inbound_aliases: &BTreeMap<String, String>,
) -> XrayStatsDelta {
    let mut snapshot = XrayStatsDelta::default();
    if raw.is_empty() {
        return snapshot;
    }
    let Ok(root) = serde_json::from_slice::<Value>(raw) else {
        return snapshot;
    };
    let Some(items) = root.get("stat").and_then(Value::as_array) else {
        return snapshot;
    };

    for item in items {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        let val = parse_proto_int64(item.get("value"));
        let parts: Vec<&str> = name.split(">>>").collect();
        match parts.as_slice() {
            ["inbound", tag, "traffic", dir] => {
                let Some(norm_tag) = normalize_inbound_tag(tag, inbound_aliases) else {
                    continue;
                };
                if val == 0 {
                    continue;
                }
                let entry = snapshot.inbounds.entry(norm_tag.to_owned()).or_default();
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
                let entry = snapshot.outbounds.entry((*tag).to_owned()).or_default();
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
                let entry = snapshot.devices.entry(key).or_default();
                match *dir {
                    "uplink" => {
                        entry.0 = entry.0.saturating_add(val);
                    }
                    "downlink" => {
                        entry.1 = entry.1.saturating_add(val);
                    }
                    _ => {}
                }
            }
            ["user", user_key, "online"] => {
                let Some(key) = normalize_user_key(user_key) else {
                    continue;
                };
                if val > 0 {
                    let entry = snapshot.devices.entry(key).or_default();
                    entry.2 = true;
                }
            }
            _ => {}
        }
    }

    snapshot
}

/// Parse Xray `api statsquery` protojson output without any preset-specific inbound tag aliases.
pub fn parse_xray_statsquery_json(raw: &[u8]) -> XrayStatsDelta {
    parse_xray_statsquery_json_with_aliases(raw, &BTreeMap::new())
}

fn normalize_user_key(raw: &str) -> Option<String> {
    if let Some(uuid) = raw.strip_prefix("device:") {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    } else if let Some(uuid) = raw.strip_prefix("client:") {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(format!("client:{trimmed}"))
        }
    } else if raw.starts_with("node-default:") {
        Some(raw.to_owned())
    } else {
        None
    }
}

/// Query Xray's built-in `api statsquery --server=...` WITHOUT `-reset` via argv-only `ProcessRunner`.
///
/// Non-destructive polling guarantees that a crash prior to `atomic_write` never loses traffic.
pub fn query_xray_stats_raw(
    runner: &dyn ProcessRunner,
    xray_binary: &str,
    api_server: &str,
    inbound_aliases: &BTreeMap<String, String>,
) -> XrayStatsDelta {
    let spec = CommandSpec::new(
        xray_binary,
        ["api", "statsquery", &format!("--server={api_server}")],
    )
    .with_timeout(Duration::from_secs(XRAY_STATS_TIMEOUT_SECS))
    .with_allow_non_zero(true);

    let Ok(output) = runner.run(&spec) else {
        return XrayStatsDelta::default();
    };
    if output.exit_code != 0 {
        return XrayStatsDelta::default();
    }
    parse_xray_statsquery_json_with_aliases(&output.stdout, inbound_aliases)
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

/// Apply an already-differenced delta into the persisted ledger atomically under `traffic-stats.lock`.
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

/// Apply a raw cumulative Xray stats snapshot using crash-safe monotonic diffing against
/// `ledger.last_raw`, updating totals and `last_raw` atomically under `traffic-stats.lock`.
pub fn apply_xray_raw_snapshot_at(
    state_dir: &Path,
    raw: &XrayStatsDelta,
    now: u64,
) -> Result<TrafficLedger, DomainError> {
    private_dir(state_dir)?;
    let dir = state_dir.join("admin");
    private_dir(&dir)?;
    let _lock = FileLockGuard::acquire(&stats_lock_path(state_dir), None)?;
    let mut ledger = read_ledger_unlocked(state_dir);
    let was_reset = apply_period_reset_if_due(&mut ledger, now);

    let mut changed = was_reset;

    for (tag, &(cur_up, cur_down)) in &raw.inbounds {
        let (prev_up, prev_down) = ledger.last_raw.inbounds.get(tag).copied().unwrap_or((0, 0));
        let dup = monotonic_counter_delta(prev_up, cur_up);
        let ddown = monotonic_counter_delta(prev_down, cur_down);
        if (prev_up, prev_down) != (cur_up, cur_down) {
            ledger
                .last_raw
                .inbounds
                .insert(tag.clone(), (cur_up, cur_down));
            changed = true;
        }
        if dup > 0 || ddown > 0 {
            let entry = ledger.inbounds.entry(tag.clone()).or_default();
            entry.up_bytes = entry.up_bytes.saturating_add(dup);
            entry.down_bytes = entry.down_bytes.saturating_add(ddown);
            entry.updated_at = now;
            changed = true;
        }
    }

    for (tag, &(cur_up, cur_down)) in &raw.outbounds {
        let (prev_up, prev_down) = ledger
            .last_raw
            .outbounds
            .get(tag)
            .copied()
            .unwrap_or((0, 0));
        let dup = monotonic_counter_delta(prev_up, cur_up);
        let ddown = monotonic_counter_delta(prev_down, cur_down);
        if (prev_up, prev_down) != (cur_up, cur_down) {
            ledger
                .last_raw
                .outbounds
                .insert(tag.clone(), (cur_up, cur_down));
            changed = true;
        }
        if dup > 0 || ddown > 0 {
            let entry = ledger.outbounds.entry(tag.clone()).or_default();
            entry.up_bytes = entry.up_bytes.saturating_add(dup);
            entry.down_bytes = entry.down_bytes.saturating_add(ddown);
            entry.updated_at = now;
            changed = true;
        }
    }

    for (dev_key, &(cur_up, cur_down, online_flag)) in &raw.devices {
        let (prev_up, prev_down) = ledger
            .last_raw
            .devices
            .get(dev_key)
            .copied()
            .unwrap_or((0, 0));
        let dup = monotonic_counter_delta(prev_up, cur_up);
        let ddown = monotonic_counter_delta(prev_down, cur_down);
        if (prev_up, prev_down) != (cur_up, cur_down) {
            ledger
                .last_raw
                .devices
                .insert(dev_key.clone(), (cur_up, cur_down));
            changed = true;
        }
        if dup > 0 || ddown > 0 || online_flag {
            let entry = ledger.devices.entry(dev_key.clone()).or_default();
            entry.up_bytes = entry.up_bytes.saturating_add(dup);
            entry.down_bytes = entry.down_bytes.saturating_add(ddown);
            entry.last_active_at = Some(now);
            changed = true;
        }
    }

    if changed {
        write_ledger_unlocked(state_dir, &ledger)?;
    }
    Ok(ledger)
}

/// Query Xray stats non-destructively and atomically accumulate the monotonic delta into
/// `state_dir/admin/traffic-stats.json`.
pub fn collect_and_accumulate_xray_stats(
    state_dir: &Path,
    runner: &dyn ProcessRunner,
    xray_binary: &str,
    api_server: &str,
    inbound_aliases: &BTreeMap<String, String>,
) -> Result<TrafficLedger, DomainError> {
    let raw = query_xray_stats_raw(runner, xray_binary, api_server, inbound_aliases);
    apply_xray_raw_snapshot_at(state_dir, &raw, now_secs())
}

/// Reset traffic counters for a scope (`all`, `inbound:<tag>`, `outbound:<tag>`, `device:<uuid>`),
/// an explicit list of device UUIDs, and/or update the automatic `reset_period`.
///
/// Preserves `last_raw` baselines so subsequent non-destructive Xray polls do not re-count
/// pre-reset cumulative bytes.
pub fn reset_traffic_stats(
    state_dir: &Path,
    scope: Option<&str>,
    reset_period: Option<TrafficResetPeriod>,
    device_ids: Option<&[String]>,
    inbound_aliases: &BTreeMap<String, String>,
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
            let trimmed = tag.trim();
            let norm = normalize_inbound_tag(trimmed, inbound_aliases).unwrap_or(trimmed);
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

/// Host-backed implementation of `TrafficMeterPort` owned by `nodectl-sys-host`.
pub struct HostTrafficMeter {
    state_dir: PathBuf,
    runner: Arc<dyn ProcessRunner>,
    api_server: String,
    inbound_aliases: BTreeMap<String, String>,
}

impl HostTrafficMeter {
    pub fn new(state_dir: PathBuf, runner: Arc<dyn ProcessRunner>) -> Self {
        Self {
            state_dir,
            runner,
            api_server: DEFAULT_XRAY_API_SERVER.to_owned(),
            inbound_aliases: BTreeMap::new(),
        }
    }

    pub fn with_inbound_aliases(mut self, aliases: BTreeMap<String, String>) -> Self {
        self.inbound_aliases = aliases;
        self
    }

    pub fn with_api_server(mut self, api_server: impl Into<String>) -> Self {
        self.api_server = api_server.into();
        self
    }
}

impl TrafficMeterPort for HostTrafficMeter {
    fn snapshot(&self, now_unix: u64) -> TrafficLedgerView {
        load_traffic_ledger(&self.state_dir).to_view(now_unix)
    }

    fn reset_devices(&self, device_ids: &[String]) -> Result<(), DomainError> {
        let _ = reset_traffic_stats(
            &self.state_dir,
            None,
            None,
            Some(device_ids),
            &self.inbound_aliases,
        )?;
        Ok(())
    }

    fn reset_stats(
        &self,
        scope: Option<&str>,
        reset_period: Option<&str>,
        device_ids: Option<&[String]>,
        now_unix: u64,
    ) -> Result<TrafficLedgerView, DomainError> {
        let parsed_period = match reset_period {
            Some(raw) => Some(TrafficResetPeriod::parse_str(raw)?),
            None => None,
        };
        let ledger = reset_traffic_stats(
            &self.state_dir,
            scope,
            parsed_period,
            device_ids,
            &self.inbound_aliases,
        )?;
        Ok(ledger.to_view(now_unix))
    }

    fn collect_once(&self) -> Result<TrafficLedgerView, DomainError> {
        let xray_bin = default_xray_binary();
        let ledger = collect_and_accumulate_xray_stats(
            &self.state_dir,
            self.runner.as_ref(),
            &xray_bin,
            &self.api_server,
            &self.inbound_aliases,
        )?;
        Ok(ledger.to_view(now_secs()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nodectl_contracts::ports::CommandOutput;
    use std::sync::Mutex;

    struct ScriptedRunner {
        responses: Mutex<Vec<Vec<u8>>>,
        recorded_args: Mutex<Vec<Vec<String>>>,
    }

    impl ScriptedRunner {
        fn new(responses: Vec<Vec<u8>>) -> Self {
            Self {
                responses: Mutex::new(responses),
                recorded_args: Mutex::new(Vec::new()),
            }
        }
    }

    impl ProcessRunner for ScriptedRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
            self.recorded_args.lock().unwrap().push(spec.args.clone());
            let mut guard = self.responses.lock().unwrap();
            let stdout = if guard.is_empty() {
                b"{}".to_vec()
            } else {
                guard.remove(0)
            };
            Ok(CommandOutput {
                exit_code: 0,
                stdout,
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn parses_protojson_string_number_omitted_and_applies_parameterized_aliases() {
        let raw = br#"{
            "stat": [
                { "name": "inbound>>>vless-xhttp>>>traffic>>>uplink", "value": "1176" },
                { "name": "inbound>>>vless-xhttp>>>traffic>>>downlink", "value": 2048 },
                { "name": "inbound>>>vless-reality>>>traffic>>>uplink", "value": "50" },
                { "name": "inbound>>>vless-reality-ipv6>>>traffic>>>uplink", "value": "70" },
                { "name": "inbound>>>managed-deadbeef-ipv6>>>traffic>>>downlink", "value": "90" },
                { "name": "inbound>>>edge-v4>>>traffic>>>uplink", "value": "100" },
                { "name": "inbound>>>edge-v6>>>traffic>>>uplink", "value": 250 },
                { "name": "inbound>>>edge-v6>>>traffic>>>downlink" },
                { "name": "inbound>>>api>>>traffic>>>uplink", "value": "99999" },
                { "name": "outbound>>>direct>>>traffic>>>downlink", "value": "4096" },
                { "name": "user>>>device:11111111-1111-1111-1111-111111111111>>>traffic>>>uplink", "value": "512" },
                { "name": "user>>>device:11111111-1111-1111-1111-111111111111>>>traffic>>>downlink", "value": 1024 },
                { "name": "user>>>device:22222222-2222-2222-2222-222222222222>>>online", "value": "1" },
                { "name": "user>>>node-default:xhttp>>>traffic>>>uplink", "value": "333" }
            ]
        }"#;

        let mut aliases = BTreeMap::new();
        aliases.insert("edge-v6".to_owned(), "edge-v4".to_owned());

        let snapshot = parse_xray_statsquery_json_with_aliases(raw, &aliases);
        assert_eq!(snapshot.inbounds.get("vless-xhttp"), Some(&(1176, 2048)));
        assert_eq!(snapshot.inbounds.get("vless-reality"), Some(&(120, 0)));
        assert!(!snapshot.inbounds.contains_key("vless-reality-ipv6"));
        assert_eq!(snapshot.inbounds.get("managed-deadbeef"), Some(&(0, 90)));
        assert!(!snapshot.inbounds.contains_key("managed-deadbeef-ipv6"));
        assert_eq!(snapshot.inbounds.get("edge-v4"), Some(&(350, 0)));
        assert!(!snapshot.inbounds.contains_key("edge-v6"));
        assert!(!snapshot.inbounds.contains_key("api"));
        assert_eq!(snapshot.outbounds.get("direct"), Some(&(0, 4096)));
        assert_eq!(
            snapshot.devices.get("11111111-1111-1111-1111-111111111111"),
            Some(&(512, 1024, false))
        );
        assert_eq!(
            snapshot.devices.get("22222222-2222-2222-2222-222222222222"),
            Some(&(0, 0, true))
        );
        assert_eq!(
            snapshot.devices.get("node-default:xhttp"),
            Some(&(333, 0, false))
        );
    }

    #[test]
    fn monotonic_diffing_handles_steady_growth_xray_restart_and_never_passes_reset_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path();
        let runner = ScriptedRunner::new(vec![
            // Poll 1: Xray reports cumulative 1000 up / 500 down
            br#"{"stat":[
                {"name":"inbound>>>vless-xhttp>>>traffic>>>uplink","value":"1000"},
                {"name":"user>>>device:aaaa>>>traffic>>>downlink","value":500}
            ]}"#
            .to_vec(),
            // Poll 2: Xray cumulative grows to 1600 up / 900 down -> deltas +600 / +400
            br#"{"stat":[
                {"name":"inbound>>>vless-xhttp>>>traffic>>>uplink","value":"1600"},
                {"name":"user>>>device:aaaa>>>traffic>>>downlink","value":900}
            ]}"#
            .to_vec(),
            // Poll 3: Unchanged cumulative 1600 / 900 -> delta 0 (idempotent)
            br#"{"stat":[
                {"name":"inbound>>>vless-xhttp>>>traffic>>>uplink","value":"1600"},
                {"name":"user>>>device:aaaa>>>traffic>>>downlink","value":900}
            ]}"#
            .to_vec(),
            // Poll 4: Xray restarted! Counters wrapped to 250 / 120 (< prev) -> deltas +250 / +120
            br#"{"stat":[
                {"name":"inbound>>>vless-xhttp>>>traffic>>>uplink","value":"250"},
                {"name":"user>>>device:aaaa>>>traffic>>>downlink","value":120}
            ]}"#
            .to_vec(),
        ]);

        let aliases = BTreeMap::new();
        let l1 = collect_and_accumulate_xray_stats(
            state_dir,
            &runner,
            "xray",
            DEFAULT_XRAY_API_SERVER,
            &aliases,
        )
        .unwrap();
        assert_eq!(l1.inbounds["vless-xhttp"].up_bytes, 1000);
        assert_eq!(l1.devices["aaaa"].down_bytes, 500);

        let l2 = collect_and_accumulate_xray_stats(
            state_dir,
            &runner,
            "xray",
            DEFAULT_XRAY_API_SERVER,
            &aliases,
        )
        .unwrap();
        assert_eq!(l2.inbounds["vless-xhttp"].up_bytes, 1600);
        assert_eq!(l2.devices["aaaa"].down_bytes, 900);

        let l3 = collect_and_accumulate_xray_stats(
            state_dir,
            &runner,
            "xray",
            DEFAULT_XRAY_API_SERVER,
            &aliases,
        )
        .unwrap();
        assert_eq!(l3.inbounds["vless-xhttp"].up_bytes, 1600);
        assert_eq!(l3.devices["aaaa"].down_bytes, 900);

        let l4 = collect_and_accumulate_xray_stats(
            state_dir,
            &runner,
            "xray",
            DEFAULT_XRAY_API_SERVER,
            &aliases,
        )
        .unwrap();
        assert_eq!(l4.inbounds["vless-xhttp"].up_bytes, 1850);
        assert_eq!(l4.devices["aaaa"].down_bytes, 1020);

        // Verify `-reset` was NEVER passed to `xray api statsquery`
        for args in runner.recorded_args.lock().unwrap().iter() {
            assert!(
                !args.iter().any(|a| a == "-reset"),
                "non-destructive polling must never pass -reset: {args:?}"
            );
        }

        // Resetting device counter preserves last_raw baseline so next poll at 320 only adds +200
        let l5 = reset_traffic_stats(
            state_dir,
            Some("device:aaaa"),
            Some(TrafficResetPeriod::Daily),
            None,
            &aliases,
        )
        .unwrap();
        assert!(!l5.devices.contains_key("aaaa"));
        assert_eq!(l5.last_raw.devices.get("aaaa"), Some(&(0, 120)));

        let next_raw = parse_xray_statsquery_json(
            br#"{"stat":[{"name":"user>>>device:aaaa>>>traffic>>>downlink","value":320}]}"#,
        );
        let l6 = apply_xray_raw_snapshot_at(state_dir, &next_raw, now_secs()).unwrap();
        assert_eq!(l6.devices["aaaa"].down_bytes, 200);

        // Simulate next UTC day -> auto-resets counters!
        let next_day = l6.last_reset_at + 86_400;
        let l7 =
            accumulate_traffic_delta_at(state_dir, &XrayStatsDelta::default(), next_day).unwrap();
        assert!(l7.inbounds.is_empty());
        assert_eq!(l7.last_reset_at, next_day);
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
