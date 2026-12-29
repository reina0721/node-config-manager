use crate::exec::HostProcessRunner;
use nodectl_contracts::ports::{CommandSpec, DetectedHostIps, HostNetworkPort, ProcessRunner};
use nodectl_kernel::DomainError;
use serde_json::Value;

const VIRTUAL_IFACE_PREFIXES: &[&str] = &["tun", "warp", "docker", "br-", "veth", "lo", "virbr"];

/// Discovers global unicast IPv4/IPv6 addresses via `ip -j address show scope global`,
/// excluding virtual tunnel/container interfaces.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostNetworkDetector;

impl HostNetworkDetector {
    pub const fn new() -> Self {
        Self
    }

    fn parse_ip_json(raw: &[u8]) -> Vec<String> {
        let Ok(interfaces) = serde_json::from_slice::<Vec<Value>>(raw) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for iface in interfaces {
            let name = iface["ifname"].as_str().unwrap_or_default();
            if VIRTUAL_IFACE_PREFIXES.iter().any(|p| name.starts_with(p)) {
                continue;
            }
            if let Some(addrs) = iface["addr_info"].as_array() {
                for entry in addrs {
                    if let Some(ip) = entry["local"].as_str()
                        && !ip.is_empty()
                    {
                        found.push(ip.to_owned());
                    }
                }
            }
        }
        found.sort();
        found.dedup();
        found
    }

    fn query_family(v6: bool) -> Vec<String> {
        let family = if v6 { "-6" } else { "-4" };
        let spec = CommandSpec::new("ip", [family, "-j", "address", "show", "scope", "global"]);
        match HostProcessRunner.run(&spec) {
            Ok(out) => Self::parse_ip_json(&out.stdout),
            Err(_) => Vec::new(),
        }
    }
}

impl HostNetworkPort for HostNetworkDetector {
    fn detect_public_ips(&self) -> Result<DetectedHostIps, DomainError> {
        Ok(DetectedHostIps {
            ipv4: Self::query_family(false),
            ipv6: Self::query_family(true),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_virtual_interfaces_and_deduplicates_global_ips() {
        let sample = br#"[
            {"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},
            {"ifname":"warp-cn","addr_info":[{"local":"172.16.0.2"}]},
            {"ifname":"docker0","addr_info":[{"local":"172.17.0.1"}]},
            {"ifname":"eth0","addr_info":[{"local":"203.0.113.10"},{"local":"203.0.113.10"}]}
        ]"#;
        let ips = HostNetworkDetector::parse_ip_json(sample);
        assert_eq!(ips, vec!["203.0.113.10".to_owned()]);
    }
}
