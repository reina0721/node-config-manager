use nodectl_contracts::api_dto::TelemetrySample;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Minimum counter delta interval (`250ms`) required before advancing the rate baseline.
///
/// Rapid dashboard polls (`< 100ms` / `< 250ms`) hold the previous anchor and return the
/// current smoothed EWMA rates rather than emitting false `0 B/s` spikes or resetting the anchor.
pub const MIN_DELTA_STEP: Duration = Duration::from_millis(250);

/// Fixed capacity of the stack-allocated telemetry sample history ring buffer.
pub const TELEMETRY_RING_CAPACITY: usize = 64;

/// Default continuous-time EWMA time constant `tau` (in seconds).
pub const DEFAULT_EWMA_TAU_SECS: f64 = 2.0;

/// Compute the continuous-time EWMA smoothing factor for an arbitrary sample interval `dt_secs`:
/// `alpha(dt) = 1.0 - exp(-dt / tau)`.
pub fn ewma_alpha(dt_secs: f64, tau_secs: f64) -> f64 {
    if dt_secs <= 0.0 {
        return 0.0;
    }
    if tau_secs <= 0.0 {
        return 1.0;
    }
    (1.0 - (-dt_secs / tau_secs).exp()).clamp(0.0, 1.0)
}

/// Fixed-size 64-slot stack-friendly ring buffer of `TelemetrySample` values (zero `Vec` storage).
pub struct TelemetryRingBuffer {
    slots: [Option<TelemetrySample>; TELEMETRY_RING_CAPACITY],
    write_idx: usize,
    len: usize,
}

impl Default for TelemetryRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryRingBuffer {
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| None),
            write_idx: 0,
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push(&mut self, sample: TelemetrySample) {
        self.slots[self.write_idx] = Some(sample);
        self.write_idx = (self.write_idx + 1) % TELEMETRY_RING_CAPACITY;
        if self.len < TELEMETRY_RING_CAPACITY {
            self.len += 1;
        }
    }

    pub fn latest(&self) -> Option<&TelemetrySample> {
        if self.len == 0 {
            return None;
        }
        let idx = (self.write_idx + TELEMETRY_RING_CAPACITY - 1) % TELEMETRY_RING_CAPACITY;
        self.slots[idx].as_ref()
    }

    /// Snapshot samples in chronological (oldest-to-newest) order.
    pub fn snapshot(&self) -> Vec<TelemetrySample> {
        let mut out = Vec::with_capacity(self.len);
        let start = if self.len < TELEMETRY_RING_CAPACITY {
            0
        } else {
            self.write_idx
        };
        for offset in 0..self.len {
            let idx = (start + offset) % TELEMETRY_RING_CAPACITY;
            if let Some(sample) = &self.slots[idx] {
                out.push(sample.clone());
            }
        }
        out
    }
}

struct CounterAnchor {
    observed: Instant,
    cpu: Option<(u64, u64)>,
    interfaces: Option<BTreeMap<String, (u64, u64)>>,
}

/// Read-only Linux `/proc` & `statvfs` host telemetry sampler with `250ms` minimum delta guard,
/// continuous-time EWMA smoothing (`alpha(dt) = 1 - exp(-dt / tau)`), and a 64-slot ring buffer.
/// Unavailable values are reported honestly rather than fabricated.
pub struct HostMeter {
    anchor: Option<CounterAnchor>,
    tau_secs: f64,
    ewma_initialized: bool,
    ewma_cpu: f64,
    ewma_rx_bps: f64,
    ewma_tx_bps: f64,
    history: TelemetryRingBuffer,
}

impl Default for HostMeter {
    fn default() -> Self {
        Self::with_tau(DEFAULT_EWMA_TAU_SECS)
    }
}

pub fn parse_proc_cpu(text: &str) -> Option<(u64, u64)> {
    let values = text
        .lines()
        .next()?
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    Some((
        values.iter().sum(),
        values.get(3)? + values.get(4).unwrap_or(&0),
    ))
}

pub fn parse_proc_net(text: &str) -> BTreeMap<String, (u64, u64)> {
    text.lines()
        .filter_map(|line| {
            let (name, values) = line.split_once(':')?;
            let cols: Vec<_> = values.split_whitespace().collect();
            Some((
                name.trim().to_owned(),
                (cols.first()?.parse().ok()?, cols.get(8)?.parse().ok()?),
            ))
        })
        .collect()
}

pub fn root_disk_usage() -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        let path = std::ffi::CString::new("/").ok()?;
        let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: Valid C string pointer and properly aligned output buffer.
        if unsafe { libc::statvfs(path.as_ptr(), st.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: Initialized by successful `statvfs`.
        let st = unsafe { st.assume_init() };
        let total = st.f_blocks.saturating_mul(st.f_frsize);
        let avail = st.f_bavail.saturating_mul(st.f_frsize);
        Some((total, avail))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

impl HostMeter {
    pub fn with_tau(tau_secs: f64) -> Self {
        Self {
            anchor: None,
            tau_secs: tau_secs.max(1e-6),
            ewma_initialized: false,
            ewma_cpu: 0.0,
            ewma_rx_bps: 0.0,
            ewma_tx_bps: 0.0,
            history: TelemetryRingBuffer::new(),
        }
    }

    pub fn history(&self) -> Vec<TelemetrySample> {
        self.history.snapshot()
    }

    pub const fn history_len(&self) -> usize {
        self.history.len()
    }

    /// Deterministic raw counter ingestion enforcing the `250ms` minimum delta step guard,
    /// continuous-time EWMA rate smoothing, and 64-slot ring buffer recording.
    pub fn ingest_raw(
        &mut self,
        observed: Instant,
        cpu: Option<(u64, u64)>,
        interfaces: Option<BTreeMap<String, (u64, u64)>>,
        mem_used_total: (u64, u64),
        disk_used_total: (u64, u64),
        uptime_seconds: u64,
    ) -> TelemetrySample {
        match &self.anchor {
            None => {
                if cpu.is_some() || interfaces.is_some() {
                    self.anchor = Some(CounterAnchor {
                        observed,
                        cpu,
                        interfaces,
                    });
                }
            }
            Some(prev) => {
                let dt = observed.saturating_duration_since(prev.observed);
                if dt < MIN_DELTA_STEP {
                    // Sub-250ms rapid poll: keep `self.anchor` untouched and preserve smoothed EWMA
                    // rates so rapid polling never generates false `0 B/s` spikes!
                    return TelemetrySample {
                        cpu_percent: self.ewma_cpu,
                        memory_used_bytes: mem_used_total.0,
                        memory_total_bytes: mem_used_total.1,
                        disk_used_bytes: disk_used_total.0,
                        disk_total_bytes: disk_used_total.1,
                        net_rx_bytes_per_sec: self.ewma_rx_bps.round().max(0.0) as u64,
                        net_tx_bytes_per_sec: self.ewma_tx_bps.round().max(0.0) as u64,
                        uptime_seconds,
                    };
                }

                let dt_secs = dt.as_secs_f64();
                let alpha = ewma_alpha(dt_secs, self.tau_secs);

                let inst_cpu = match (cpu, prev.cpu) {
                    (Some((total, idle)), Some((prev_t, prev_i))) => {
                        total.checked_sub(prev_t).and_then(|delta| {
                            if delta == 0 {
                                None
                            } else {
                                let idle_delta = idle.saturating_sub(prev_i).min(delta);
                                Some(100.0 * (delta - idle_delta) as f64 / delta as f64)
                            }
                        })
                    }
                    _ => None,
                };

                let inst_net = match (&interfaces, &prev.interfaces) {
                    (Some(ifaces), Some(prev_ifaces)) => {
                        let mut rx_bps = 0.0f64;
                        let mut tx_bps = 0.0f64;
                        for (name, (rx, tx)) in ifaces {
                            if name == "lo" {
                                continue;
                            }
                            if let Some((prx, ptx)) = prev_ifaces.get(name) {
                                rx_bps += rx.saturating_sub(*prx) as f64 / dt_secs;
                                tx_bps += tx.saturating_sub(*ptx) as f64 / dt_secs;
                            }
                        }
                        Some((rx_bps, tx_bps))
                    }
                    _ => None,
                };

                if !self.ewma_initialized {
                    if let Some(c) = inst_cpu {
                        self.ewma_cpu = c;
                    }
                    if let Some((rx, tx)) = inst_net {
                        self.ewma_rx_bps = rx;
                        self.ewma_tx_bps = tx;
                    }
                    if inst_cpu.is_some() || inst_net.is_some() {
                        self.ewma_initialized = true;
                    }
                } else {
                    if let Some(c) = inst_cpu {
                        self.ewma_cpu += alpha * (c - self.ewma_cpu);
                    }
                    if let Some((rx, tx)) = inst_net {
                        self.ewma_rx_bps += alpha * (rx - self.ewma_rx_bps);
                        self.ewma_tx_bps += alpha * (tx - self.ewma_tx_bps);
                    }
                }

                if cpu.is_some() || interfaces.is_some() {
                    self.anchor = Some(CounterAnchor {
                        observed,
                        cpu,
                        interfaces,
                    });
                }
            }
        }

        let sample = TelemetrySample {
            cpu_percent: self.ewma_cpu,
            memory_used_bytes: mem_used_total.0,
            memory_total_bytes: mem_used_total.1,
            disk_used_bytes: disk_used_total.0,
            disk_total_bytes: disk_used_total.1,
            net_rx_bytes_per_sec: self.ewma_rx_bps.round().max(0.0) as u64,
            net_tx_bytes_per_sec: self.ewma_tx_bps.round().max(0.0) as u64,
            uptime_seconds,
        };
        self.history.push(sample.clone());
        sample
    }

    pub fn sample_typed(&mut self) -> TelemetrySample {
        let observed = Instant::now();
        let cpu = fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| parse_proc_cpu(&s));
        let interfaces = fs::read_to_string("/proc/net/dev")
            .ok()
            .map(|s| parse_proc_net(&s));

        let (mem_total, mem_used) = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| {
                let mut map = BTreeMap::new();
                for line in s.lines() {
                    let (k, v) = line.split_once(':')?;
                    let kb = v.split_whitespace().next()?.parse::<u64>().ok()?;
                    map.insert(k, kb.saturating_mul(1024));
                }
                let total = *map.get("MemTotal")?;
                let avail = *map.get("MemAvailable")?;
                Some((total, total.saturating_sub(avail)))
            })
            .unwrap_or((0, 0));

        let (disk_total, disk_used) = root_disk_usage()
            .map(|(t, a)| (t, t.saturating_sub(a)))
            .unwrap_or((0, 0));

        let uptime_seconds = fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
            .map(|v| v.max(0.0) as u64)
            .unwrap_or(0);

        self.ingest_raw(
            observed,
            cpu,
            interfaces,
            (mem_used, mem_total),
            (disk_used, disk_total),
            uptime_seconds,
        )
    }

    pub fn sample_json(&mut self) -> Value {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let s = self.sample_typed();
        json!({
            "sample_unix": now,
            "cpu_percent": s.cpu_percent,
            "memory": {
                "total_bytes": s.memory_total_bytes,
                "used_bytes": s.memory_used_bytes,
                "available_bytes": s.memory_total_bytes.saturating_sub(s.memory_used_bytes),
            },
            "disk": {
                "mount": "/",
                "total_bytes": s.disk_total_bytes,
                "available_bytes": s.disk_total_bytes.saturating_sub(s.disk_used_bytes),
            },
            "uptime_seconds": s.uptime_seconds,
            "source": "Linux procfs/statvfs",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_cpu_and_net_lines() {
        assert_eq!(parse_proc_cpu("cpu 10 20 30 40 5 6 7 8"), Some((126, 45)));
        assert_eq!(
            parse_proc_net("eth0: 12 0 0 0 0 0 0 0 34 0")["eth0"],
            (12, 34)
        );
        assert!(parse_proc_cpu("invalid").is_none());
    }

    #[test]
    fn sub_100ms_rapid_sampling_eliminates_false_zero_spikes_and_preserves_anchor() {
        let mut meter = HostMeter::with_tau(2.0);
        let t0 = Instant::now();
        let net = |rx: u64, tx: u64| Some(BTreeMap::from([("eth0".to_owned(), (rx, tx))]));

        // Baseline anchor at t = 0.
        let s0 = meter.ingest_raw(t0, Some((1000, 800)), net(0, 0), (100, 1000), (50, 500), 10);
        assert_eq!(s0.net_rx_bytes_per_sec, 0);

        // t = 1.0s (>= 250ms): 1,000,000 B RX, 500,000 B TX, 25% CPU busy (250 busy / 1000 total).
        let s1 = meter.ingest_raw(
            t0 + Duration::from_secs(1),
            Some((2000, 1550)),
            net(1_000_000, 500_000),
            (120, 1000),
            (50, 500),
            11,
        );
        assert_eq!(s1.net_rx_bytes_per_sec, 1_000_000);
        assert_eq!(s1.net_tx_bytes_per_sec, 500_000);
        assert!((s1.cpu_percent - 25.0).abs() < 1e-6);

        // Rapid burst of sub-100ms polls (t = 1.03s, 1.07s, 1.09s) MUST NOT emit 0 B/s spikes
        // and MUST NOT advance the anchor past t = 1.0s!
        for offset_ms in [30u64, 70, 95] {
            let rapid = meter.ingest_raw(
                t0 + Duration::from_millis(1000 + offset_ms),
                Some((2000 + offset_ms, 1550 + offset_ms / 2)),
                net(1_000_000 + offset_ms * 1000, 500_000 + offset_ms * 500),
                (130, 1000),
                (50, 500),
                11,
            );
            assert_eq!(
                rapid.net_rx_bytes_per_sec, 1_000_000,
                "sub-100ms poll at +{offset_ms}ms must not spike to 0 B/s"
            );
            assert_eq!(rapid.net_tx_bytes_per_sec, 500_000);
            assert_eq!(rapid.memory_used_bytes, 130);
        }

        // At t = 1.30s (300ms since t = 1.0s anchor >= 250ms), delta is computed cleanly from t = 1.0s!
        let s2 = meter.ingest_raw(
            t0 + Duration::from_millis(1300),
            Some((2300, 1775)),
            net(1_300_000, 650_000),
            (140, 1000),
            (50, 500),
            12,
        );
        assert_eq!(s2.net_rx_bytes_per_sec, 1_000_000);
        assert_eq!(s2.net_tx_bytes_per_sec, 500_000);
    }

    #[test]
    fn continuous_time_ewma_converges_accurately_and_ring_buffer_caps_at_64_slots() {
        let tau = 2.0;
        // Verify exact formula `alpha(dt) = 1 - exp(-dt / tau)`.
        let expected_a = 1.0 - (-0.5f64 / tau).exp();
        assert!((ewma_alpha(0.5, tau) - expected_a).abs() < 1e-12);
        assert_eq!(ewma_alpha(0.0, tau), 0.0);

        let mut meter = HostMeter::with_tau(tau);
        let t0 = Instant::now();
        let mut rx_total = 0u64;

        // Seed t = 0 anchor + t = 0.5s initial rate = 0 B/s.
        meter.ingest_raw(
            t0,
            Some((0, 0)),
            Some(BTreeMap::from([("eth0".into(), (0, 0))])),
            (0, 0),
            (0, 0),
            0,
        );
        meter.ingest_raw(
            t0 + Duration::from_millis(500),
            Some((500, 500)),
            Some(BTreeMap::from([("eth0".into(), (0, 0))])),
            (0, 0),
            (0, 0),
            1,
        );

        // Step input to constant 10,000 B/s across 80 irregular (>= 250ms) intervals!
        let mut elapsed_ms = 500u64;
        for step in 0..80u64 {
            let dt_ms = if step % 2 == 0 { 300 } else { 700 };
            elapsed_ms += dt_ms;
            rx_total += 10 * dt_ms; // 10,000 B/s
            let cpu_tot = elapsed_ms;
            let cpu_idle = elapsed_ms / 2; // 50% CPU
            meter.ingest_raw(
                t0 + Duration::from_millis(elapsed_ms),
                Some((cpu_tot, cpu_idle)),
                Some(BTreeMap::from([("eth0".into(), (rx_total, 0))])),
                (0, 0),
                (0, 0),
                step + 2,
            );
        }

        // After ~40s (20 * tau), EWMA must converge tightly to 10,000 B/s and 50% CPU,
        // and the ring buffer must remain strictly bounded to 64 entries in chronological order!
        assert_eq!(meter.history_len(), TELEMETRY_RING_CAPACITY);
        let history = meter.history();
        assert_eq!(history.len(), 64);
        assert!(
            history
                .windows(2)
                .all(|w| w[0].uptime_seconds <= w[1].uptime_seconds)
        );
        let last = history.last().unwrap();
        assert!(
            (last.net_rx_bytes_per_sec as i64 - 10_000).abs() <= 2,
            "EWMA RX did not converge to 10,000 B/s: {}",
            last.net_rx_bytes_per_sec
        );
        assert!(
            (last.cpu_percent - 50.0).abs() < 0.01,
            "EWMA CPU did not converge to 50.0%: {}",
            last.cpu_percent
        );
    }
}
