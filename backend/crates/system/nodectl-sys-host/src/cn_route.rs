//! Fail-closed dual-stack RPDB policy routing for the isolated CN WARP tunnel (`usque-cn`).
//!
//! Only marked Xray sockets enter the dedicated routing table. Keeps a rejecting default
//! even after `usque` exits so an absent TUN can never fall through to `main`.

use crate::exec::{HostProcessRunner, linux_root};
use nodectl_contracts::ports::{CommandSpec, ProcessRunner};
use nodectl_kernel::{
    DomainError, ErrorCode,
    fs_atomic::{atomic_write, check_private, private_dir},
    lock::FileLockGuard,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    path::Path,
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CnRoutePhase {
    Prepare,
    Ready,
    Block,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CnRoutePolicy {
    pub interface: String,
    pub table: u32,
    pub priority: u32,
    pub mark: u32,
}

impl CnRoutePolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(self.interface.starts_with("warp-")
            && self.interface.len() <= 15
            && self
                .interface
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-'))
        {
            return Err(DomainError::validation("invalid CN interface name"));
        }
        if !((1000..=30000).contains(&self.table)
            && (1000..=30000).contains(&self.priority)
            && (1024..=65535).contains(&self.mark))
        {
            return Err(DomainError::validation(
                "CN routing table, priority, or mark outside managed range",
            ));
        }
        Ok(())
    }

    fn ip(&self, family: &str, args: &[&str]) -> Result<String, DomainError> {
        let mut all = Vec::with_capacity(args.len() + 1);
        all.push(family);
        all.extend_from_slice(args);
        let out = HostProcessRunner.run(&CommandSpec::new("ip", all))?;
        String::from_utf8(out.stdout)
            .map_err(|_| DomainError::new(ErrorCode::RuntimeFailed, "non-UTF-8 ip output"))
    }

    fn family_state(&self, family: &str) -> Result<(Vec<Value>, Vec<Value>), DomainError> {
        let all_routes: Vec<Value> =
            serde_json::from_str(&self.ip(family, &["-j", "route", "show", "table", "all"])?)
                .map_err(|e| {
                    DomainError::new(ErrorCode::RuntimeFailed, "parse ip route output")
                        .with_source(e)
                })?;
        let routes = all_routes
            .into_iter()
            .filter(|r| parse_mark(r.get("table")) == Some(self.table))
            .collect();
        let all_rules: Vec<Value> =
            serde_json::from_str(&self.ip(family, &["-j", "rule", "show"])?).map_err(|e| {
                DomainError::new(ErrorCode::RuntimeFailed, "parse ip rule output").with_source(e)
            })?;
        let rules = all_rules
            .into_iter()
            .filter(|r| {
                r["priority"].as_u64() == Some(u64::from(self.priority))
                    || r["priority"].as_u64() == Some(u64::from(self.priority + 1))
                    || parse_mark(r.get("table")) == Some(self.table)
                    || matches_mark(r, self.mark)
                    || (r["priority"]
                        .as_u64()
                        .is_some_and(|p| p > 0 && p < u64::from(self.priority))
                        && r.get("fwmark").is_none())
            })
            .collect();
        Ok((routes, rules))
    }

    fn active_families() -> &'static [&'static str] {
        let ipv6_disabled = !Path::new("/proc/net/if_inet6").exists()
            || fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
                .map(|v| v.trim() == "1")
                .unwrap_or(false);
        if ipv6_disabled {
            &["-4"]
        } else {
            &["-4", "-6"]
        }
    }

    fn state(&self) -> Result<(Vec<Value>, Vec<Value>), DomainError> {
        let mut routes = Vec::new();
        let mut rules = Vec::new();
        for family in Self::active_families() {
            let (fr, fu) = self.family_state(family)?;
            routes.extend(fr);
            rules.extend(fu);
        }
        Ok((routes, rules))
    }

    pub fn family_guarded(&self, routes: &[Value], rules: &[Value]) -> bool {
        self.owned(routes, rules)
            && rules.len() == 2
            && rules
                .iter()
                .filter(|r| r["action"] == "unreachable")
                .count()
                == 1
            && routes.iter().any(|r| {
                r["type"] == "unreachable" && r["dst"] == "default" && r["metric"] == 32767
            })
    }

    pub fn owned(&self, routes: &[Value], rules: &[Value]) -> bool {
        routes.iter().all(|r| {
            r["dst"] == "default"
                && ((r["type"] == "unreachable" && r["metric"] == 32767)
                    || (r["dev"] == self.interface && r["metric"] == 10))
                && r.get("gateway").is_none()
        }) && rules.iter().all(|r| {
            ((r["priority"].as_u64() == Some(u64::from(self.priority))
                && parse_mark(r.get("table")) == Some(self.table)
                && r.get("action").is_none())
                || (r["priority"].as_u64() == Some(u64::from(self.priority + 1))
                    && r["action"] == "unreachable"
                    && r.get("table").is_none()))
                && parse_mark(r.get("fwmark")) == Some(self.mark)
                && r["fwmask"].as_str().is_none_or(|s| s == "0xffffffff")
                && r.get("oif").is_none()
                && r.get("iif").is_none()
                && r["src"].as_str().is_none_or(|s| s == "all")
                && r.as_object().is_some_and(|o| {
                    o.keys().all(|k| {
                        [
                            "priority", "src", "table", "fwmark", "fwmask", "protocol", "action",
                        ]
                        .contains(&k.as_str())
                    })
                })
        })
    }

    pub fn reconcile(&self, phase: CnRoutePhase) -> Result<(), DomainError> {
        linux_root()?;
        self.validate()?;
        let dir = Path::new("/run/nodectl-cn-policy");
        private_dir(dir)?;
        let _lock = FileLockGuard::acquire(&dir.join("lock"), Some(Duration::from_secs(5)))?;

        let owner = dir.join("owner.json");
        let (routes, rules) = self.state()?;
        if owner.exists() {
            check_private(&owner, false)?;
            let raw = fs::read(&owner).map_err(|e| DomainError::io("read cn policy owner", e))?;
            let recorded: Self = serde_json::from_slice(&raw).map_err(|e| {
                DomainError::new(ErrorCode::PolicyViolation, "corrupt cn policy owner")
                    .with_source(e)
            })?;
            if recorded != *self || !self.owned(&routes, &rules) {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "CN routing ownership or policy drifted",
                ));
            }
        } else {
            if !matches!(phase, CnRoutePhase::Prepare) {
                return Err(DomainError::new(
                    ErrorCode::PolicyViolation,
                    "CN routing ownership record is missing",
                ));
            }
            if !routes.is_empty()
                || !rules.is_empty()
                || Path::new("/sys/class/net").join(&self.interface).exists()
            {
                return Err(DomainError::new(
                    ErrorCode::Conflict,
                    "CN policy table, rule, mark, or interface is already in use",
                ));
            }
            let bytes = serde_json::to_vec(self).map_err(|e| {
                DomainError::new(ErrorCode::Internal, "encode cn policy owner").with_source(e)
            })?;
            atomic_write(&owner, &bytes)?;
        }

        let table = self.table.to_string();
        let priority = self.priority.to_string();
        let guard_priority = (self.priority + 1).to_string();
        let mark_str = format!("{}/0xffffffff", self.mark);

        for family in Self::active_families() {
            self.ip(
                family,
                &[
                    "route",
                    "replace",
                    "unreachable",
                    "default",
                    "metric",
                    "32767",
                    "table",
                    &table,
                ],
            )?;
            let current_rules: Vec<Value> =
                serde_json::from_str(&self.ip(family, &["-j", "rule", "show"])?).map_err(|e| {
                    DomainError::new(ErrorCode::RuntimeFailed, "parse ip rule").with_source(e)
                })?;
            if !current_rules
                .iter()
                .any(|r| r["priority"].as_u64() == Some(u64::from(self.priority + 1)))
            {
                self.ip(
                    family,
                    &[
                        "rule",
                        "add",
                        "priority",
                        &guard_priority,
                        "fwmark",
                        &mark_str,
                        "unreachable",
                    ],
                )?;
            }
            if !current_rules
                .iter()
                .any(|r| r["priority"].as_u64() == Some(u64::from(self.priority)))
            {
                self.ip(
                    family,
                    &[
                        "rule", "add", "priority", &priority, "fwmark", &mark_str, "lookup", &table,
                    ],
                )?;
            }
        }

        match phase {
            CnRoutePhase::Prepare => {}
            CnRoutePhase::Ready => {
                let started = Instant::now();
                loop {
                    let ready = self
                        .ip("-j", &["link", "show", "dev", &self.interface])
                        .ok()
                        .and_then(|v| serde_json::from_str::<Vec<Value>>(&v).ok())
                        .is_some_and(|v| {
                            v.iter().any(|i| {
                                i["flags"]
                                    .as_array()
                                    .is_some_and(|flags| flags.iter().any(|f| f == "UP"))
                            })
                        });
                    if ready {
                        break;
                    }
                    if started.elapsed() >= Duration::from_secs(10) {
                        return Err(DomainError::new(
                            ErrorCode::RuntimeFailed,
                            "CN TUN interface did not become ready within 10s",
                        ));
                    }
                    thread::sleep(Duration::from_millis(100));
                }

                // Scope loose RPF solely to our ephemeral CN TUN when host strict RPF is active.
                let interface_rpf = format!("/proc/sys/net/ipv4/conf/{}/rp_filter", self.interface);
                let global: u8 = fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter")
                    .map_err(|e| DomainError::io("read global rp_filter", e))?
                    .trim()
                    .parse()
                    .map_err(|_| DomainError::validation("invalid global rp_filter value"))?;
                let current: u8 = fs::read_to_string(&interface_rpf)
                    .map_err(|e| DomainError::io("read cn interface rp_filter", e))?
                    .trim()
                    .parse()
                    .map_err(|_| DomainError::validation("invalid interface rp_filter value"))?;
                if global > 2 || current > 2 {
                    return Err(DomainError::new(
                        ErrorCode::PolicyViolation,
                        "unsupported reverse-path filtering state",
                    ));
                }
                if global.max(current) == 1 {
                    fs::write(&interface_rpf, b"2\n").map_err(|e| {
                        DomainError::io("set loose rp_filter on dedicated CN link", e)
                    })?;
                }

                for family in Self::active_families() {
                    self.ip(
                        family,
                        &[
                            "route",
                            "replace",
                            "default",
                            "dev",
                            &self.interface,
                            "metric",
                            "10",
                            "table",
                            &table,
                        ],
                    )?;
                }
            }
            CnRoutePhase::Block => {
                if self
                    .ip("-j", &["link", "show", "dev", &self.interface])
                    .is_ok()
                {
                    HostProcessRunner.run(&CommandSpec::new(
                        "ip",
                        ["link", "set", "dev", &self.interface, "down"],
                    ))?;
                }
                for family in Self::active_families() {
                    let current_routes: Vec<Value> = serde_json::from_str(
                        &self.ip(family, &["-j", "route", "show", "table", &table])?,
                    )
                    .map_err(|e| {
                        DomainError::new(ErrorCode::RuntimeFailed, "parse cn table routes")
                            .with_source(e)
                    })?;
                    if current_routes
                        .iter()
                        .any(|r| r["dev"] == self.interface && r["metric"] == 10)
                    {
                        self.ip(
                            family,
                            &[
                                "route",
                                "del",
                                "default",
                                "dev",
                                &self.interface,
                                "metric",
                                "10",
                                "table",
                                &table,
                            ],
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn parse_mark(value: Option<&Value>) -> Option<u32> {
    value.and_then(|v| {
        v.as_u64().and_then(|n| n.try_into().ok()).or_else(|| {
            let text = v.as_str()?;
            if let Some(hex) = text.strip_prefix("0x") {
                u32::from_str_radix(hex, 16).ok()
            } else {
                text.parse().ok()
            }
        })
    })
}

fn matches_mark(rule: &Value, candidate: u32) -> bool {
    parse_mark(rule.get("fwmark")).is_some_and(|value| {
        let mask = parse_mark(rule.get("fwmask")).unwrap_or(u32::MAX);
        candidate & mask == value & mask
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_family_needs_reject_route_lookup_and_terminal_guard() {
        let p = CnRoutePolicy {
            interface: "warp-cn".into(),
            table: 5271,
            priority: 15271,
            mark: 5271,
        };
        let route = serde_json::json!({"dst":"default","type":"unreachable","metric":32767});
        let lookup =
            serde_json::json!({"priority":15271,"table":5271,"src":"all","fwmark":"0x1497"});
        let terminal = serde_json::json!({"priority":15272,"action":"unreachable","src":"all","fwmark":"0x1497"});
        let routes = [route];
        let rules = [lookup.clone(), terminal.clone()];
        assert!(p.family_guarded(&routes, &rules));
        assert!(!p.family_guarded(&[], &rules));
        assert!(!p.family_guarded(&routes, &[]));
        assert!(!p.family_guarded(&routes, &[lookup.clone(), lookup]));
        assert!(!p.family_guarded(&routes, &[terminal.clone(), terminal]));
    }

    #[test]
    fn foreign_routes_rules_and_global_tables_are_rejected() {
        let mut p = CnRoutePolicy {
            interface: "warp-cn".into(),
            table: 5271,
            priority: 15271,
            mark: 5271,
        };
        assert!(p.validate().is_ok());
        let good = serde_json::json!({"dst":"default","type":"unreachable","metric":32767});
        assert!(p.owned(std::slice::from_ref(&good), &[]));
        assert!(p.owned(
            std::slice::from_ref(&good),
            &[serde_json::json!({
                "priority":15271,"table":"5271","src":"all","fwmark":"0x1497"
            })]
        ));
        assert!(!p.owned(
            &[serde_json::json!({"dst":"default","dev":"eth0","metric":10})],
            &[]
        ));
        assert!(!p.owned(
            &[good],
            &[serde_json::json!({"priority":15271,"table":5271,"src":"all"})]
        ));
        p.table = 254;
        assert!(p.validate().is_err());
        assert!(matches_mark(
            &serde_json::json!({"fwmark":"0x1000","fwmask":"0xf000"}),
            5271
        ));
    }
}
