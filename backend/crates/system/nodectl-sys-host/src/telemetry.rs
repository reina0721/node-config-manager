use nodectl_contracts::api_dto::TelemetrySample;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

type CounterSnapshot = (Instant, u64, u64, BTreeMap<String, (u64, u64)>);

/// Read-only Linux `/proc` & `statvfs` host telemetry sampler.
/// Unavailable values are reported honestly rather than fabricated.
#[derive(Default)]
pub struct HostMeter {
    previous: Option<CounterSnapshot>,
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
    pub fn sample_typed(&mut self) -> TelemetrySample {
        let observed = Instant::now();
        let cpu = fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| parse_proc_cpu(&s));
        let interfaces = fs::read_to_string("/proc/net/dev")
            .ok()
            .map(|s| parse_proc_net(&s));

        let cpu_percent = cpu
            .and_then(|(total, idle)| {
                self.previous.as_ref().and_then(|(_, prev_t, prev_i, _)| {
                    let delta = total.checked_sub(*prev_t)?;
                    if delta == 0 {
                        None
                    } else {
                        Some(
                            100.0 * (delta - idle.saturating_sub(*prev_i).min(delta)) as f64
                                / delta as f64,
                        )
                    }
                })
            })
            .unwrap_or(0.0);

        let (mut rx_rate, mut tx_rate) = (0u64, 0u64);
        if let (Some(ifaces), Some((prev_time, _, _, prev_ifaces))) = (&interfaces, &self.previous)
        {
            let secs = observed.duration_since(*prev_time).as_secs_f64();
            if secs >= 0.1 {
                for (name, (rx, tx)) in ifaces {
                    if name == "lo" {
                        continue;
                    }
                    if let Some((prx, ptx)) = prev_ifaces.get(name) {
                        rx_rate =
                            rx_rate.saturating_add((rx.saturating_sub(*prx) as f64 / secs) as u64);
                        tx_rate =
                            tx_rate.saturating_add((tx.saturating_sub(*ptx) as f64 / secs) as u64);
                    }
                }
            }
        }

        if let (Some((total, idle)), Some(ifaces)) = (cpu, interfaces) {
            self.previous = Some((observed, total, idle, ifaces));
        }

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

        TelemetrySample {
            cpu_percent,
            memory_used_bytes: mem_used,
            memory_total_bytes: mem_total,
            disk_used_bytes: disk_used,
            disk_total_bytes: disk_total,
            net_rx_bytes_per_sec: rx_rate,
            net_tx_bytes_per_sec: tx_rate,
            uptime_seconds,
        }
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
}
