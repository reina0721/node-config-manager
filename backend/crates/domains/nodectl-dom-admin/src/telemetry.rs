use crate::dto::TelemetryHistorySample;
use nodectl_http::{HttpRuntime, auth::now_secs};
use std::{collections::VecDeque, fs};

pub const TELEMETRY_HISTORY_CAPACITY: usize = 120;
pub const TELEMETRY_INTERVAL_SECS: u64 = 5;

#[derive(Debug)]
pub struct TelemetryHistory {
    cap: usize,
    samples: VecDeque<TelemetryHistorySample>,
}

impl Default for TelemetryHistory {
    fn default() -> Self {
        Self::new(TELEMETRY_HISTORY_CAPACITY)
    }
}

impl TelemetryHistory {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            samples: VecDeque::with_capacity(cap),
        }
    }

    pub fn push(&mut self, sample: TelemetryHistorySample) {
        while self.samples.len() >= self.cap {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    pub fn snapshot(&self) -> Vec<TelemetryHistorySample> {
        self.samples.iter().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.samples.len()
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

pub fn collect_telemetry_sample(http: &HttpRuntime) -> TelemetryHistorySample {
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

    #[test]
    fn ring_buffer_caps_at_120_and_evicts_oldest() {
        let mut hist = TelemetryHistory::default();
        for i in 0..150u64 {
            hist.push(TelemetryHistorySample {
                ts_unix: i,
                cpu_pct: 10.0,
                mem_pct: 20.0,
                swap_pct: 0.0,
                disk_pct: 30.0,
                net_rx_bps: i * 10,
                net_tx_bps: i * 5,
                tcp_conns: 4,
                udp_conns: 2,
            });
        }
        assert_eq!(hist.len(), TELEMETRY_HISTORY_CAPACITY);
        let snap = hist.snapshot();
        assert_eq!(snap.first().unwrap().ts_unix, 30);
        assert_eq!(snap.last().unwrap().ts_unix, 149);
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
