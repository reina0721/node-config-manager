use crate::exec::HostProcessRunner;
use nodectl_contracts::ports::{CommandSpec, DetectedHostIps, HostNetworkPort, ProcessRunner};
use nodectl_kernel::DomainError;
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const VIRTUAL_IFACE_PREFIXES: &[&str] = &["tun", "warp", "docker", "br-", "veth", "lo", "virbr"];

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_cgnat
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !is_ula && !is_link_local
}

fn is_globally_routable(raw: &str) -> bool {
    match raw.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => is_public_ipv4(v4),
        Ok(IpAddr::V6(v6)) => is_public_ipv6(v6),
        Err(_) => false,
    }
}

/// Discovers globally routable unicast IPv4/IPv6 addresses via `ip -j address show scope global`,
/// excluding virtual interfaces, RFC1918/CGNAT/ULA private ranges, and deprecated/temporary IPv6.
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
                    if entry["deprecated"].as_bool() == Some(true)
                        || entry["temporary"].as_bool() == Some(true)
                    {
                        continue;
                    }
                    if let Some(ip) = entry["local"].as_str()
                        && !ip.is_empty()
                        && is_globally_routable(ip)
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
    fn filters_virtual_interfaces_private_ranges_and_deduplicates_global_ips() {
        let sample = br#"[
            {"ifname":"lo","addr_info":[{"local":"127.0.0.1"}]},
            {"ifname":"warp-cn","addr_info":[{"local":"172.16.0.2"}]},
            {"ifname":"docker0","addr_info":[{"local":"172.17.0.1"}]},
            {"ifname":"eth0","addr_info":[
                {"local":"10.0.0.5"},
                {"local":"100.64.0.10"},
                {"local":"192.168.1.20"},
                {"local":"fd00::1"},
                {"local":"2606:4700::1","deprecated":true},
                {"local":"2606:4700::2","temporary":true},
                {"local":"1.1.1.1"},
                {"local":"1.1.1.1"}
            ]}
        ]"#;
        let ips = HostNetworkDetector::parse_ip_json(sample);
        assert_eq!(ips, vec!["1.1.1.1".to_owned()]);
    }
}
