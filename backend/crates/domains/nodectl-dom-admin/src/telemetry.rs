use crate::dto::TelemetryHistorySample;
use nodectl_http::{HttpRuntime, auth::now_secs};
use nodectl_kernel::fs_atomic::{atomic_write, check_private, private_dir};
use serde::{Deserialize, Serialize};
use std::{collections::VecDeque, fs, path::Path};

pub const TELEMETRY_HISTORY_CAPACITY: usize = 120;
pub const TELEMETRY_INTERVAL_SECS: u64 = 5;
pub const TELEMETRY_24H_CAPACITY: usize = 288;
pub const TELEMETRY_24H_BUCKET_SECS: u64 = 300;
pub const TELEMETRY_7D_CAPACITY: usize = 336;
pub const TELEMETRY_7D_BUCKET_SECS: u64 = 1_800;
const TELEMETRY_FLUSH_DEBOUNCE_SECS: u64 = 120;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BucketAccum {
    bucket_start: u64,
    last_ts: u64,
    count: u64,
    cpu_pct_sum: f64,
    mem_pct_sum: f64,
    swap_pct_sum: f64,
    disk_pct_sum: f64,
    net_rx_bps_sum: u128,
    net_tx_bps_sum: u128,
    tcp_conns_sum: u128,
    udp_conns_sum: u128,
}

impl BucketAccum {
    fn start(bucket_start: u64, s: &TelemetryHistorySample) -> Self {
        Self {
            bucket_start,
            last_ts: s.ts_unix,
            count: 1,
            cpu_pct_sum: s.cpu_pct,
            mem_pct_sum: s.mem_pct,
            swap_pct_sum: s.swap_pct,
            disk_pct_sum: s.disk_pct,
            net_rx_bps_sum: u128::from(s.net_rx_bps),
            net_tx_bps_sum: u128::from(s.net_tx_bps),
            tcp_conns_sum: u128::from(s.tcp_conns),
            udp_conns_sum: u128::from(s.udp_conns),
        }
    }

    fn fold(&mut self, s: &TelemetryHistorySample) {
        self.last_ts = s.ts_unix;
        self.count = self.count.saturating_add(1);
        self.cpu_pct_sum += s.cpu_pct;
        self.mem_pct_sum += s.mem_pct;
        self.swap_pct_sum += s.swap_pct;
        self.disk_pct_sum += s.disk_pct;
        self.net_rx_bps_sum = self.net_rx_bps_sum.saturating_add(u128::from(s.net_rx_bps));
        self.net_tx_bps_sum = self.net_tx_bps_sum.saturating_add(u128::from(s.net_tx_bps));
        self.tcp_conns_sum = self.tcp_conns_sum.saturating_add(u128::from(s.tcp_conns));
        self.udp_conns_sum = self.udp_conns_sum.saturating_add(u128::from(s.udp_conns));
    }

    fn finalize(&self) -> TelemetryHistorySample {
        let n = self.count.max(1);
        let nf = n as f64;
        let nu = u128::from(n);
        TelemetryHistorySample {
            ts_unix: self.last_ts,
            cpu_pct: self.cpu_pct_sum / nf,
            mem_pct: self.mem_pct_sum / nf,
            swap_pct: self.swap_pct_sum / nf,
            disk_pct: self.disk_pct_sum / nf,
            net_rx_bps: (self.net_rx_bps_sum / nu) as u64,
            net_tx_bps: (self.net_tx_bps_sum / nu) as u64,
            tcp_conns: (self.tcp_conns_sum / nu) as u64,
            udp_conns: (self.udp_conns_sum / nu) as u64,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PersistedTelemetryHistory {
    version: u32,
    #[serde(default)]
    tier_10m: Vec<TelemetryHistorySample>,
    #[serde(default)]
    tier_24h: Vec<TelemetryHistorySample>,
    #[serde(default)]
    tier_7d: Vec<TelemetryHistorySample>,
}

#[derive(Debug)]
pub struct TelemetryHistory {
    cap_10m: usize,
    samples_10m: VecDeque<TelemetryHistorySample>,
    samples_24h: VecDeque<TelemetryHistorySample>,
    samples_7d: VecDeque<TelemetryHistorySample>,
    accum_24h: Option<BucketAccum>,
    accum_7d: Option<BucketAccum>,
    last_flush_at: u64,
    hydrated: bool,
}

impl Default for TelemetryHistory {
    fn default() -> Self {
        Self::new(TELEMETRY_HISTORY_CAPACITY)
    }
}

fn push_capped(
    buf: &mut VecDeque<TelemetryHistorySample>,
    cap: usize,
    sample: TelemetryHistorySample,
) {
    while buf.len() >= cap {
        buf.pop_front();
    }
    buf.push_back(sample);
}

fn fold_bucket(
    accum: &mut Option<BucketAccum>,
    out: &mut VecDeque<TelemetryHistorySample>,
    cap: usize,
    bucket_secs: u64,
    sample: &TelemetryHistorySample,
) {
    let bucket_start = (sample.ts_unix / bucket_secs) * bucket_secs;
    match accum {
        Some(cur) if cur.bucket_start == bucket_start => {
            cur.fold(sample);
        }
        Some(prev) => {
            let finalized = prev.finalize();
            push_capped(out, cap, finalized);
            *accum = Some(BucketAccum::start(bucket_start, sample));
        }
        None => {
            *accum = Some(BucketAccum::start(bucket_start, sample));
        }
    }
}

impl TelemetryHistory {
    pub(crate) fn new(cap: usize) -> Self {
        let cap_10m = cap.max(1);
        Self {
            cap_10m,
            samples_10m: VecDeque::with_capacity(cap_10m),
            samples_24h: VecDeque::with_capacity(TELEMETRY_24H_CAPACITY),
            samples_7d: VecDeque::with_capacity(TELEMETRY_7D_CAPACITY),
            accum_24h: None,
            accum_7d: None,
            last_flush_at: 0,
            hydrated: false,
        }
    }

    pub(crate) fn hydrate_from_store(&mut self, state_dir: &Path) {
        if self.hydrated {
            return;
        }
        self.hydrated = true;
        let path = state_dir.join("admin").join("telemetry-history.json");
        if !path.is_file() || check_private(&path, false).is_err() {
            return;
        }
        let Ok(bytes) = fs::read(&path) else {
            return;
        };
        let Ok(persisted) = serde_json::from_slice::<PersistedTelemetryHistory>(&bytes) else {
            return;
        };
        if self.samples_10m.is_empty() {
            for s in persisted.tier_10m {
                push_capped(&mut self.samples_10m, self.cap_10m, s);
            }
        }
        if self.samples_24h.is_empty() {
            for s in persisted.tier_24h {
                push_capped(&mut self.samples_24h, TELEMETRY_24H_CAPACITY, s);
            }
        }
        if self.samples_7d.is_empty() {
            for s in persisted.tier_7d {
                push_capped(&mut self.samples_7d, TELEMETRY_7D_CAPACITY, s);
            }
        }
        self.last_flush_at = now_secs();
    }

    pub(crate) fn push(&mut self, sample: TelemetryHistorySample) {
        fold_bucket(
            &mut self.accum_24h,
            &mut self.samples_24h,
            TELEMETRY_24H_CAPACITY,
            TELEMETRY_24H_BUCKET_SECS,
            &sample,
        );
        fold_bucket(
            &mut self.accum_7d,
            &mut self.samples_7d,
            TELEMETRY_7D_CAPACITY,
            TELEMETRY_7D_BUCKET_SECS,
            &sample,
        );
        push_capped(&mut self.samples_10m, self.cap_10m, sample);
    }

    pub(crate) fn snapshot_range(&self, range: Option<&str>) -> (u64, Vec<TelemetryHistorySample>) {
        match range.map(|r| r.trim().to_ascii_lowercase()).as_deref() {
            Some("24h") => {
                let mut out: Vec<TelemetryHistorySample> =
                    self.samples_24h.iter().cloned().collect();
                if let Some(cur) = &self.accum_24h {
                    if out.len() >= TELEMETRY_24H_CAPACITY {
                        out.remove(0);
                    }
                    out.push(cur.finalize());
                }
                (TELEMETRY_24H_BUCKET_SECS, out)
            }
            Some("7d") => {
                let mut out: Vec<TelemetryHistorySample> =
                    self.samples_7d.iter().cloned().collect();
                if let Some(cur) = &self.accum_7d {
                    if out.len() >= TELEMETRY_7D_CAPACITY {
                        out.remove(0);
                    }
                    out.push(cur.finalize());
                }
                (TELEMETRY_7D_BUCKET_SECS, out)
            }
            _ => (
                TELEMETRY_INTERVAL_SECS,
                self.samples_10m.iter().cloned().collect(),
            ),
        }
    }

    pub(crate) fn maybe_flush(&mut self, state_dir: &Path) {
        let now = now_secs();
        if self.last_flush_at > 0
            && now.saturating_sub(self.last_flush_at) < TELEMETRY_FLUSH_DEBOUNCE_SECS
        {
            return;
        }
        self.flush_now(state_dir, now);
    }

    fn flush_now(&mut self, state_dir: &Path, now: u64) {
        if private_dir(state_dir).is_err() {
            return;
        }
        let admin_dir = state_dir.join("admin");
        if private_dir(&admin_dir).is_err() {
            return;
        }
        let (_, tier_24h) = self.snapshot_range(Some("24h"));
        let (_, tier_7d) = self.snapshot_range(Some("7d"));
        let payload = PersistedTelemetryHistory {
            version: 1,
            tier_10m: self.samples_10m.iter().cloned().collect(),
            tier_24h,
            tier_7d,
        };
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            // best-effort: telemetry-history.json persistence is non-critical; in-memory ring remains authoritative.
            let _ = atomic_write(&admin_dir.join("telemetry-history.json"), &bytes);
            self.last_flush_at = now;
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.samples_10m.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.samples_10m.len()
    }
}

fn parse_swap_pct(meminfo: &str) -> f64 {
    let mut total_kb: Option<u64> = None;
    let mut free_kb: Option<u64> = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("SwapTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("SwapFree:") {
            free_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }
    match (total_kb, free_kb) {
        (Some(total), Some(free)) if total > 0 => {
            let used = total.saturating_sub(free);
            (100.0 * used as f64 / total as f64).clamp(0.0, 100.0)
        }
        _ => 0.0,
    }
}

fn count_proc_net_sockets(text: &str) -> u64 {
    text.lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .count() as u64
}

fn read_swap_pct() -> f64 {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .map(|s| parse_swap_pct(&s))
        .unwrap_or(0.0)
}

fn read_socket_counts() -> (u64, u64) {
    let tcp4 = fs::read_to_string("/proc/net/tcp")
        .ok()
        .map(|s| count_proc_net_sockets(&s))
        .unwrap_or(0);
    let tcp6 = fs::read_to_string("/proc/net/tcp6")
        .ok()
        .map(|s| count_proc_net_sockets(&s))
        .unwrap_or(0);
    let udp4 = fs::read_to_string("/proc/net/udp")
        .ok()
        .map(|s| count_proc_net_sockets(&s))
        .unwrap_or(0);
    let udp6 = fs::read_to_string("/proc/net/udp6")
        .ok()
        .map(|s| count_proc_net_sockets(&s))
        .unwrap_or(0);
    (tcp4.saturating_add(tcp6), udp4.saturating_add(udp6))
}

pub(crate) fn collect_telemetry_sample(http: &HttpRuntime) -> TelemetryHistorySample {
    let base = http.meter.lock().map(|mut m| m.sample_typed()).unwrap_or(
        nodectl_contracts::api_dto::TelemetrySample {
            cpu_percent: 0.0,
            memory_used_bytes: 0,
            memory_total_bytes: 0,
            disk_used_bytes: 0,
            disk_total_bytes: 0,
            net_rx_bytes_per_sec: 0,
            net_tx_bytes_per_sec: 0,
            uptime_seconds: 0,
        },
    );
    let mem_pct = if base.memory_total_bytes > 0 {
        (100.0 * base.memory_used_bytes as f64 / base.memory_total_bytes as f64).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let disk_pct = if base.disk_total_bytes > 0 {
        (100.0 * base.disk_used_bytes as f64 / base.disk_total_bytes as f64).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let swap_pct = read_swap_pct();
    let (tcp_conns, udp_conns) = read_socket_counts();
    TelemetryHistorySample {
        ts_unix: now_secs(),
        cpu_pct: base.cpu_percent,
        mem_pct,
        swap_pct,
        disk_pct,
        net_rx_bps: base.net_rx_bytes_per_sec,
        net_tx_bps: base.net_tx_bytes_per_sec,
        tcp_conns,
        udp_conns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sample(ts_unix: u64, cpu_pct: f64, net_rx_bps: u64) -> TelemetryHistorySample {
        TelemetryHistorySample {
            ts_unix,
            cpu_pct,
            mem_pct: 20.0,
            swap_pct: 0.0,
            disk_pct: 30.0,
            net_rx_bps,
            net_tx_bps: net_rx_bps / 2,
            tcp_conns: 4,
            udp_conns: 2,
        }
    }

    #[test]
    fn ring_buffer_caps_at_120_and_evicts_oldest() {
        let mut hist = TelemetryHistory::default();
        for i in 0..150u64 {
            hist.push(make_sample(i, 10.0, i * 10));
        }
        assert_eq!(hist.len(), TELEMETRY_HISTORY_CAPACITY);
        let (interval, snap) = hist.snapshot_range(Some("10m"));
        assert_eq!(interval, TELEMETRY_INTERVAL_SECS);
        assert_eq!(snap.first().unwrap().ts_unix, 30);
        assert_eq!(snap.last().unwrap().ts_unix, 149);
    }

    #[test]
    fn downsamples_24h_and_7d_buckets_and_persists_to_disk() {
        let mut hist = TelemetryHistory::default();
        // Two samples in bucket 0 (0..300), one sample in bucket 1 (300..600), one in 7d bucket 1 (1800..)
        hist.push(make_sample(10, 20.0, 100));
        hist.push(make_sample(20, 40.0, 300));
        hist.push(make_sample(310, 80.0, 500));
        hist.push(make_sample(1_850, 60.0, 900));

        let (int_24h, snap_24h) = hist.snapshot_range(Some("24h"));
        assert_eq!(int_24h, TELEMETRY_24H_BUCKET_SECS);
        assert_eq!(snap_24h.len(), 3);
        assert!((snap_24h[0].cpu_pct - 30.0).abs() < 1e-6);
        assert_eq!(snap_24h[0].net_rx_bps, 200);
        assert!((snap_24h[1].cpu_pct - 80.0).abs() < 1e-6);

        let (int_7d, snap_7d) = hist.snapshot_range(Some("7d"));
        assert_eq!(int_7d, TELEMETRY_7D_BUCKET_SECS);
        assert_eq!(snap_7d.len(), 2);
        // First 7d bucket averages 20, 40, 80 -> 46.666...
        assert!((snap_7d[0].cpu_pct - (140.0 / 3.0)).abs() < 1e-6);
        assert!((snap_7d[1].cpu_pct - 60.0).abs() < 1e-6);

        // Persist and reload into fresh TelemetryHistory
        let tmp = std::env::temp_dir().join(format!("nodectl-telemetry-test-{}", now_secs()));
        let _ = fs::remove_dir_all(&tmp);
        hist.flush_now(&tmp, 1_000);
        let mut reloaded = TelemetryHistory::default();
        reloaded.hydrate_from_store(&tmp);
        assert_eq!(reloaded.snapshot_range(Some("24h")).1.len(), 3);
        assert_eq!(reloaded.snapshot_range(Some("7d")).1.len(), 2);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_swap_pct_and_proc_net_counts() {
        let mem = "MemTotal: 1000 kB\nSwapTotal: 2000 kB\nSwapFree: 500 kB\n";
        assert!((parse_swap_pct(mem) - 75.0).abs() < 1e-6);
        assert_eq!(parse_swap_pct("SwapTotal: 0 kB\nSwapFree: 0 kB\n"), 0.0);

        let tcp = "  sl  local_address rem_address st\n   0: 0100007F:1F90 00000000:0000 0A\n   1: 0100007F:01BB 00000000:0000 0A\n";
        assert_eq!(count_proc_net_sockets(tcp), 2);
    }
}
