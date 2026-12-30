use crate::cloudflare::{CloudflareClient, DnsRecordSpec};
use nodectl_contracts::{
    api_dto::{DnsPreflightCheck, DnsVerifyResponse, TlsCertInfo},
    lifecycle::JobStepStatus,
    ports::{CommandOutput, CommandSpec, DnsTlsProvisionPort, ProcessRunner, StepObserver},
};
use nodectl_kernel::{DomainError, ErrorCode, digest_bytes, fs_atomic::private_dir, versions_lock};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const DEFAULT_PUBLIC_RESOLVERS: &[&str] = &["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"];
pub const QTYPE_A: u16 = 1;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;
const MAX_DNS_POINTER_JUMPS: usize = 16;

static NEXT_DNS_TX_ID: AtomicU16 = AtomicU16::new(0x4E43);

fn next_dns_tx_id() -> u16 {
    let seq = NEXT_DNS_TX_ID.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u16;
    seq ^ nanos.rotate_left(5)
}

/// Parsed DNS resource record answer from an RFC 1035 wire response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsAnswerRecord {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Txt(String),
}

/// Parsed RFC 1035 DNS UDP response packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsWireResponse {
    pub tx_id: u16,
    pub rcode: u8,
    pub answers: Vec<DnsAnswerRecord>,
}

/// Encode a minimal, standards-compliant RFC 1035 UDP query packet (`RD = 1`, `QDCOUNT = 1`).
pub fn encode_rfc1035_query(tx_id: u16, qname: &str, qtype: u16) -> Result<Vec<u8>, DomainError> {
    let trimmed = qname.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(DomainError::validation("invalid DNS query hostname length"));
    }
    let mut pkt = Vec::with_capacity(18 + trimmed.len());
    // 12-byte RFC 1035 §4.1.1 header
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // QR=0, OPCODE=0, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(DomainError::validation("invalid DNS label in query"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(pkt)
}

fn skip_rfc1035_name(packet: &[u8], start: usize) -> Result<usize, DomainError> {
    let mut pos = start;
    let mut end_after_first_ptr = None;
    let mut jumps = 0usize;

    loop {
        if pos >= packet.len() {
            return Err(DomainError::validation("truncated DNS name in response"));
        }
        let b = packet[pos];
        if b == 0 {
            return Ok(end_after_first_ptr.unwrap_or(pos + 1));
        }
        match b & 0xC0 {
            0xC0 => {
                if pos + 1 >= packet.len() {
                    return Err(DomainError::validation(
                        "truncated DNS compression pointer in response",
                    ));
                }
                if end_after_first_ptr.is_none() {
                    end_after_first_ptr = Some(pos + 2);
                }
                let target = (((b & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
                jumps += 1;
                if jumps > MAX_DNS_POINTER_JUMPS || target >= packet.len() {
                    return Err(DomainError::validation(
                        "cyclic or excessive DNS compression pointer in response",
                    ));
                }
                pos = target;
            }
            0x00 => {
                let len = b as usize;
                pos += 1 + len;
                if pos > packet.len() {
                    return Err(DomainError::validation("DNS label exceeds packet bounds"));
                }
            }
            _ => {
                return Err(DomainError::validation(
                    "unsupported extended DNS label bits",
                ));
            }
        }
    }
}

/// Parse an RFC 1035 UDP response packet, verifying `expected_tx_id` and `QR = 1`.
pub fn parse_rfc1035_response(
    packet: &[u8],
    expected_tx_id: u16,
) -> Result<DnsWireResponse, DomainError> {
    if packet.len() < 12 {
        return Err(DomainError::validation(
            "DNS response shorter than 12-byte header",
        ));
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return Err(DomainError::validation("DNS transaction ID mismatch"));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 == 0 {
        return Err(DomainError::validation(
            "DNS packet is not a response (QR=0)",
        ));
    }
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_rfc1035_name(packet, offset)?;
        if offset + 4 > packet.len() {
            return Err(DomainError::validation("truncated DNS question section"));
        }
        offset += 4;
    }

    let mut answers = Vec::with_capacity(ancount.min(32));
    for _ in 0..ancount {
        offset = skip_rfc1035_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err(DomainError::validation(
                "truncated DNS resource record header",
            ));
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return Err(DomainError::validation(
                "truncated DNS resource record rdata",
            ));
        }
        let rdata = &packet[offset..offset + rdlength];
        offset += rdlength;

        if rclass != QCLASS_IN {
            continue;
        }
        match rtype {
            QTYPE_A if rdlength == 4 => {
                answers.push(DnsAnswerRecord::A(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            }
            QTYPE_AAAA if rdlength == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                answers.push(DnsAnswerRecord::Aaaa(Ipv6Addr::from(octets)));
            }
            QTYPE_TXT => {
                let mut pos = 0usize;
                let mut combined = String::new();
                while pos < rdata.len() {
                    let chunk_len = rdata[pos] as usize;
                    pos += 1;
                    if pos + chunk_len > rdata.len() {
                        return Err(DomainError::validation(
                            "truncated TXT character-string in DNS rdata",
                        ));
                    }
                    combined.push_str(&String::from_utf8_lossy(&rdata[pos..pos + chunk_len]));
                    pos += chunk_len;
                }
                answers.push(DnsAnswerRecord::Txt(combined));
            }
            _ => {}
        }
    }

    Ok(DnsWireResponse {
        tx_id,
        rcode,
        answers,
    })
}

/// Execute a single bounded UDP RFC 1035 query against `resolver`.
pub fn udp_dns_query(
    resolver: SocketAddr,
    qname: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<DnsWireResponse, DomainError> {
    let bind_addr: SocketAddr = if resolver.is_ipv6() {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| DomainError::io("bind UDP DNS socket", e))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| DomainError::io("set UDP DNS read timeout", e))?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| DomainError::io("set UDP DNS write timeout", e))?;

    let tx_id = next_dns_tx_id();
    let req = encode_rfc1035_query(tx_id, qname, qtype)?;
    sock.send_to(&req, resolver)
        .map_err(|e| DomainError::io("send UDP DNS query", e))?;

    let mut buf = [0u8; 1500];
    let (n, from) = sock
        .recv_from(&mut buf)
        .map_err(|e| DomainError::io("receive UDP DNS response", e))?;
    if from.ip() != resolver.ip() {
        return Err(DomainError::validation(
            "unexpected UDP source address in DNS reply",
        ));
    }
    parse_rfc1035_response(&buf[..n], tx_id)
}

/// Outcome of the multi-resolver 2/3 quorum stability probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsQuorumOutcome {
    /// `>= 2/3` resolvers satisfied the query across `rounds` consecutive polling rounds.
    Converged {
        rounds: usize,
        matched_resolvers: usize,
    },
    /// Outbound UDP port 53 was completely unreachable across all resolvers; caller degrades
    /// gracefully to a short bounded fallback settle instead of hanging.
    UdpBlockedFallback,
    /// UDP 53 was reachable, but quorum did not converge within `max_wait`.
    TimedOut { last_matched: usize },
}

/// Pure quorum state machine probing `resolvers` across `required_consecutive_rounds` (e.g. 2)
/// with `>= 2/3` resolver quorum per round.
pub fn probe_quorum_with<F>(
    resolver_count: usize,
    required_consecutive_rounds: usize,
    max_wait: Duration,
    poll_interval: Duration,
    fallback_sleep: Duration,
    mut query_one: F,
) -> DnsQuorumOutcome
where
    F: FnMut(usize) -> Result<bool, DomainError>,
{
    if resolver_count == 0 {
        return DnsQuorumOutcome::Converged {
            rounds: 0,
            matched_resolvers: 0,
        };
    }
    let quorum = (resolver_count * 2).div_ceil(3).max(1);
    let target_rounds = required_consecutive_rounds.max(1);
    let started = Instant::now();
    let mut consecutive = 0usize;

    loop {
        let mut reachable = 0usize;
        let mut matched = 0usize;
        for idx in 0..resolver_count {
            if let Ok(ok) = query_one(idx) {
                reachable += 1;
                if ok {
                    matched += 1;
                }
            }
        }
        let last_matched = matched;

        if reachable == 0 {
            if !fallback_sleep.is_zero() {
                thread::sleep(fallback_sleep);
            }
            return DnsQuorumOutcome::UdpBlockedFallback;
        }

        if matched >= quorum {
            consecutive += 1;
            if consecutive >= target_rounds {
                return DnsQuorumOutcome::Converged {
                    rounds: consecutive,
                    matched_resolvers: matched,
                };
            }
        } else {
            consecutive = 0;
        }

        if started.elapsed() >= max_wait {
            return DnsQuorumOutcome::TimedOut { last_matched };
        }
        let remaining = max_wait.saturating_sub(started.elapsed());
        thread::sleep(poll_interval.min(remaining));
    }
}

/// Probe TXT record propagation across multiple public UDP resolvers (e.g. `1.1.1.1:53`,
/// `8.8.8.8:53`, `9.9.9.9:53`), requiring `>= 2/3` quorum across 2 consecutive rounds.
/// When `expected_txt` is `None`, checks clean resolver responsiveness (`NOERROR` or `NXDOMAIN`,
/// i.e. non-`SERVFAIL`).
pub fn probe_txt_quorum_stability(
    qname: &str,
    expected_txt: Option<&str>,
    resolvers: &[SocketAddr],
    per_query_timeout: Duration,
    max_wait: Duration,
    poll_interval: Duration,
    fallback_sleep: Duration,
) -> DnsQuorumOutcome {
    probe_quorum_with(
        resolvers.len(),
        2,
        max_wait,
        poll_interval,
        fallback_sleep,
        |idx| {
            let resp = udp_dns_query(resolvers[idx], qname, QTYPE_TXT, per_query_timeout)?;
            Ok(match expected_txt {
                Some(want) => {
                    resp.rcode == 0
                        && resp
                            .answers
                            .iter()
                            .any(|a| matches!(a, DnsAnswerRecord::Txt(v) if v == want))
                }
                None => matches!(resp.rcode, 0 | 3),
            })
        },
    )
}

fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xfe00) != 0xfc00 // RFC 4193 ULA
                && (v6.segments()[0] & 0xffc0) != 0xfe80 // link-local
        }
    }
}

/// Result of prechecking public A/AAAA records before starting an HTTP-01 ACME issuance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Http01DnsPrecheck {
    Skipped,
    UdpBlockedFallback,
    Resolved(Vec<IpAddr>),
}

/// Precheck `domain` A/AAAA resolution across `resolvers` before HTTP-01 issuance so typos,
/// unconfigured `NXDOMAIN` records, or RFC 1918 private-IP records fail fast with actionable diagnostics.
pub fn precheck_http01_dns(
    domain: &str,
    resolvers: &[SocketAddr],
    per_query_timeout: Duration,
) -> Result<Http01DnsPrecheck, DomainError> {
    if resolvers.is_empty() {
        return Ok(Http01DnsPrecheck::Skipped);
    }
    let quorum = (resolvers.len() * 2).div_ceil(3).max(1);
    let mut reachable = 0usize;
    let mut empty_or_nxdomain = 0usize;
    let mut resolved_ips = Vec::new();

    for &resolver in resolvers {
        let a_res = udp_dns_query(resolver, domain, QTYPE_A, per_query_timeout);
        let aaaa_res = udp_dns_query(resolver, domain, QTYPE_AAAA, per_query_timeout);
        if a_res.is_err() && aaaa_res.is_err() {
            continue;
        }
        reachable += 1;
        let mut found_for_resolver = false;
        for resp in [a_res.ok(), aaaa_res.ok()].into_iter().flatten() {
            if resp.rcode == 0 {
                for ans in resp.answers {
                    match ans {
                        DnsAnswerRecord::A(v4) => {
                            found_for_resolver = true;
                            let ip = IpAddr::V4(v4);
                            if !resolved_ips.contains(&ip) {
                                resolved_ips.push(ip);
                            }
                        }
                        DnsAnswerRecord::Aaaa(v6) => {
                            found_for_resolver = true;
                            let ip = IpAddr::V6(v6);
                            if !resolved_ips.contains(&ip) {
                                resolved_ips.push(ip);
                            }
                        }
                        DnsAnswerRecord::Txt(_) => {}
                    }
                }
            }
        }
        if !found_for_resolver {
            empty_or_nxdomain += 1;
        }
    }

    if reachable == 0 {
        return Ok(Http01DnsPrecheck::UdpBlockedFallback);
    }
    if resolved_ips.is_empty() && empty_or_nxdomain >= quorum {
        return Err(DomainError::validation(format!(
            "HTTP-01 DNS precheck failed: `{domain}` has no public A or AAAA records across DNS quorum"
        )));
    }
    if !resolved_ips.is_empty() && !resolved_ips.iter().copied().any(is_public_routable_ip) {
        return Err(DomainError::validation(format!(
            "HTTP-01 DNS precheck failed: `{domain}` resolves only to non-public IP addresses"
        )));
    }
    Ok(Http01DnsPrecheck::Resolved(resolved_ips))
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in input.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn summarize_command_failure(out: &CommandOutput, secret: Option<&str>) -> String {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let redacted = match secret.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tok) => combined.replace(tok, "[REDACTED]"),
        None => combined,
    };
    let tail: Vec<&str> = redacted
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let joined = tail.join(" | ");
    if joined.is_empty() {
        format!("exit code {}", out.exit_code)
    } else {
        truncate_chars(&joined, 260)
    }
}

/// Verifies an installed X.509 PEM certificate chain and minimum 24h validity using OpenSSL.
pub fn verify_certificate_chain(
    runner: &dyn ProcessRunner,
    cert_dir: &Path,
) -> Result<String, DomainError> {
    let fullchain = cert_dir.join("fullchain.pem");
    let fullchain_s = fullchain
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 certificate path"))?;
    let out = runner.run(&CommandSpec::new(
        "openssl",
        [
            "x509",
            "-in",
            fullchain_s,
            "-noout",
            "-dates",
            "-ext",
            "subjectAltName",
            "-issuer",
        ],
    ))?;
    runner.run(&CommandSpec::new(
        "openssl",
        ["x509", "-in", fullchain_s, "-noout", "-checkend", "86400"],
    ))?;
    String::from_utf8(out.stdout)
        .map_err(|_| DomainError::new(ErrorCode::RuntimeFailed, "non-UTF-8 openssl output"))
}

/// Parses installed `fullchain.pem` metadata (Subject, Issuer, SANs, validity dates) via OpenSSL.
pub fn inspect_certificate_file(
    runner: &dyn ProcessRunner,
    cert_dir: &Path,
) -> Option<TlsCertInfo> {
    let fullchain = cert_dir.join("fullchain.pem");
    if !fullchain.is_file() {
        return None;
    }
    let fullchain_s = fullchain.to_str()?;
    let out = runner
        .run(
            &CommandSpec::new(
                "openssl",
                [
                    "x509",
                    "-in",
                    fullchain_s,
                    "-noout",
                    "-subject",
                    "-issuer",
                    "-dates",
                    "-ext",
                    "subjectAltName",
                ],
            )
            .with_allow_non_zero(true),
        )
        .ok()?;
    if out.exit_code != 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut subject = String::new();
    let mut issuer = String::new();
    let mut not_before = String::new();
    let mut not_after = String::new();
    let mut sans = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("subject=") {
            subject = rest.trim().to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("issuer=") {
            issuer = rest.trim().to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("notBefore=") {
            not_before = rest.trim().to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("notAfter=") {
            not_after = rest.trim().to_owned();
        } else if trimmed.contains("DNS:") || trimmed.contains("IP Address:") {
            for item in trimmed.split(',') {
                let s = item.trim();
                if let Some(dns) = s.strip_prefix("DNS:") {
                    sans.push(dns.trim().to_owned());
                } else if let Some(ip) = s.strip_prefix("IP Address:") {
                    sans.push(ip.trim().to_owned());
                }
            }
        }
    }
    Some(TlsCertInfo {
        subject,
        issuer,
        not_before,
        not_after,
        days_remaining: None,
        sans,
    })
}

/// Deterministic, SHA-256 verified `acme.sh` installation inside `acme_home` (under `state_dir/acme`),
/// bypassing `get.acme.sh`, `git`, `cron`, and `/root` (fully compatible with `ProtectSystem=strict`).
fn ensure_acme_sh(
    runner: &dyn ProcessRunner,
    acme_home: &Path,
    email: Option<&str>,
) -> Result<PathBuf, DomainError> {
    let acme_bin = acme_home.join("acme.sh");
    let clean_email = email.map(str::trim).filter(|s| !s.is_empty());
    if acme_bin.is_file() {
        if let (Some(em), Some(bin_s), Some(home_s)) =
            (clean_email, acme_bin.to_str(), acme_home.to_str())
        {
            let mut upd = CommandSpec::new(
                bin_s,
                [
                    "--home",
                    home_s,
                    "--update-account",
                    "--accountemail",
                    em,
                    "--server",
                    "letsencrypt",
                ],
            )
            .with_timeout(Duration::from_secs(30))
            .with_allow_non_zero(true);
            upd.env.push(("HOME".into(), home_s.into()));
            upd.inherit_proxy_env = true;
            // best-effort: align ACME contact email when operator updates it later.
            let _ = runner.run(&upd);
        }
        return Ok(acme_bin);
    }
    if !cfg!(target_os = "linux") {
        return Err(DomainError::new(
            ErrorCode::DependencyMissing,
            "acme.sh certificate provisioning requires Linux",
        ));
    }

    let lock = versions_lock();
    let version = lock.version("acme").unwrap_or("3.1.8");
    let archive_url = lock.string_field("acme", "archive_url")?;
    let expected_sha = lock.string_field("acme", "archive_sha256")?;

    private_dir(acme_home)?;
    let tmp = tempfile::tempdir().map_err(|e| DomainError::io("create acme tempdir", e))?;
    let tarball = tmp.path().join("acme.tar.gz");
    let tarball_s = tarball
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 acme tarball path"))?;

    let mut curl = CommandSpec::new(
        "curl",
        [
            "--disable",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "20",
            "--max-time",
            "180",
            "-o",
            tarball_s,
            archive_url,
        ],
    )
    .with_timeout(Duration::from_secs(190))
    .with_allow_non_zero(true);
    curl.inherit_proxy_env = true;
    let curl_out = runner.run(&curl)?;
    if curl_out.exit_code != 0 {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!(
                "download acme.sh {version} failed (curl exit {}): {}",
                curl_out.exit_code,
                summarize_command_failure(&curl_out, None)
            ),
        ));
    }

    let bytes = fs::read(&tarball).map_err(|e| DomainError::io("read acme tarball", e))?;
    if digest_bytes(&bytes) != expected_sha {
        return Err(DomainError::new(
            ErrorCode::PolicyViolation,
            format!("acme.sh {version} tarball SHA-256 mismatch"),
        ));
    }

    let extract_dir = tmp.path().join("src");
    fs::create_dir_all(&extract_dir).map_err(|e| DomainError::io("create acme extract dir", e))?;
    let extract_s = extract_dir
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 acme extract dir"))?;
    let tar_out = runner.run(
        &CommandSpec::new("tar", ["-xzf", tarball_s, "-C", extract_s]).with_allow_non_zero(true),
    )?;
    if tar_out.exit_code != 0 {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!(
                "extract acme.sh {version} failed: {}",
                summarize_command_failure(&tar_out, None)
            ),
        ));
    }

    let extracted_root = extract_dir.join(format!("acme.sh-{version}"));
    let installer = extracted_root.join("acme.sh");
    let installer_s = installer
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 acme installer path"))?;
    let acme_home_s = acme_home
        .to_str()
        .ok_or_else(|| DomainError::validation("non-UTF-8 acme home path"))?;
    let mut install_args: Vec<&str> = vec![
        installer_s,
        "--install",
        "--nocron",
        "--noprofile",
        "--home",
        acme_home_s,
    ];
    if let Some(em) = clean_email {
        install_args.push("--accountemail");
        install_args.push(em);
    }

    let mut install_cmd = CommandSpec::new("sh", install_args)
        .with_timeout(Duration::from_secs(90))
        .with_allow_non_zero(true);
    install_cmd.cwd = Some(extracted_root);
    install_cmd.env.push(("HOME".into(), acme_home_s.into()));
    install_cmd.inherit_proxy_env = true;
    let inst_out = runner.run(&install_cmd)?;
    if inst_out.exit_code != 0 || !acme_bin.is_file() {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            format!(
                "acme.sh {version} install into {acme_home_s} failed (exit {}): {}",
                inst_out.exit_code,
                summarize_command_failure(&inst_out, None)
            ),
        ));
    }
    Ok(acme_bin)
}

/// Concrete `DnsTlsProvisionPort` combining `CloudflareClient` DNS upsert + pinned `acme.sh` TLS issuance.
pub struct InfraDnsTlsProvisioner {
    runner: Arc<dyn ProcessRunner>,
    acme_home: PathBuf,
    resolvers: Vec<SocketAddr>,
}

impl InfraDnsTlsProvisioner {
    pub fn new(runner: Arc<dyn ProcessRunner>, acme_home: PathBuf) -> Self {
        #[cfg(not(test))]
        let resolvers: Vec<SocketAddr> = DEFAULT_PUBLIC_RESOLVERS
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        #[cfg(test)]
        let resolvers: Vec<SocketAddr> = Vec::new();
        Self {
            runner,
            acme_home,
            resolvers,
        }
    }

    pub fn with_resolvers(mut self, resolvers: Vec<SocketAddr>) -> Self {
        self.resolvers = resolvers;
        self
    }

    fn probe_tool(&self, name: &str, args: &[&str]) -> DnsPreflightCheck {
        match self
            .runner
            .run(&CommandSpec::new(name, args.iter().copied()).with_allow_non_zero(true))
        {
            Ok(out) if out.exit_code == 0 => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let first_line = stdout
                    .lines()
                    .next()
                    .or_else(|| stderr.lines().next())
                    .map(|s| truncate_chars(s.trim(), 80));
                DnsPreflightCheck {
                    name: name.to_owned(),
                    ok: true,
                    detail: first_line,
                }
            }
            Ok(out) => DnsPreflightCheck {
                name: name.to_owned(),
                ok: false,
                detail: Some(format!("exit {}", out.exit_code)),
            },
            Err(err) => DnsPreflightCheck {
                name: name.to_owned(),
                ok: false,
                detail: Some(err.detail),
            },
        }
    }
    fn probe_nginx_h3(&self) -> DnsPreflightCheck {
        let bin = if Path::new("/usr/sbin/nginx").is_file() {
            "/usr/sbin/nginx"
        } else {
            "nginx"
        };
        match self
            .runner
            .run(&CommandSpec::new(bin, ["-V"]).with_allow_non_zero(true))
        {
            Ok(out) if out.exit_code == 0 => {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                if combined.contains("http_v2_module") && combined.contains("http_v3_module") {
                    DnsPreflightCheck {
                        name: "nginx".into(),
                        ok: true,
                        detail: Some("HTTP/2 + HTTP/3 ready".into()),
                    }
                } else {
                    DnsPreflightCheck {
                        name: "nginx".into(),
                        ok: false,
                        detail: Some("missing http_v3_module (auto-upgrade via nginx.org)".into()),
                    }
                }
            }
            _ => DnsPreflightCheck {
                name: "nginx".into(),
                ok: false,
                detail: Some("auto-install official nginx.org (HTTP/3)".into()),
            },
        }
    }

    fn probe_xray(&self) -> DnsPreflightCheck {
        let xray_bin = Path::new("/usr/local/bin/xray");
        if xray_bin.is_file()
            && let Ok(out) = self.runner.run(
                &CommandSpec::new("/usr/local/bin/xray", ["version"]).with_allow_non_zero(true),
            )
            && out.exit_code == 0
        {
            let first_line = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .map(|s| truncate_chars(s.trim(), 80));
            return DnsPreflightCheck {
                name: "xray".into(),
                ok: true,
                detail: first_line,
            };
        }
        DnsPreflightCheck {
            name: "xray".into(),
            ok: false,
            detail: Some(format!(
                "auto-install locked xray {}",
                versions_lock().version("xray").unwrap_or("pinned")
            )),
        }
    }
}

impl DnsTlsProvisionPort for InfraDnsTlsProvisioner {
    fn verify_cloudflare_token(
        &self,
        cloudflare_token: &str,
        domains: &[String],
    ) -> Result<DnsVerifyResponse, DomainError> {
        let cf = CloudflareClient::new(self.runner.as_ref(), cloudflare_token.to_owned())?;
        cf.verify_token(domains)
    }

    fn inspect_certificate(&self, cert_dir: &Path) -> Option<TlsCertInfo> {
        inspect_certificate_file(self.runner.as_ref(), cert_dir)
    }

    fn preflight_checks(&self) -> Vec<DnsPreflightCheck> {
        let acme_bin = self.acme_home.join("acme.sh");
        vec![
            self.probe_tool("curl", &["--version"]),
            self.probe_tool("tar", &["--version"]),
            self.probe_tool("openssl", &["version"]),
            self.probe_nginx_h3(),
            self.probe_xray(),
            DnsPreflightCheck {
                name: "acme.sh".into(),
                ok: acme_bin.is_file(),
                detail: Some(if acme_bin.is_file() {
                    acme_bin.display().to_string()
                } else {
                    format!("auto-install pinned 3.1.8 to {}", self.acme_home.display())
                }),
            },
        ]
    }

    fn provision_cloudflare(
        &self,
        domain: &str,
        reality_domain: &str,
        ipv4: &str,
        ipv6: Option<&str>,
        cert_dir: &Path,
        cloudflare_token: &str,
        acme_email: Option<&str>,
    ) -> Result<String, DomainError> {
        let noop = |_: &str, _: JobStepStatus, _: Option<&str>| {};
        self.provision_cloudflare_stepwise(
            domain,
            reality_domain,
            ipv4,
            ipv6,
            cert_dir,
            cloudflare_token,
            acme_email,
            &noop,
        )
    }

    fn provision_cloudflare_stepwise(
        &self,
        domain: &str,
        reality_domain: &str,
        ipv4: &str,
        ipv6: Option<&str>,
        cert_dir: &Path,
        cloudflare_token: &str,
        acme_email: Option<&str>,
        on_step: &StepObserver<'_>,
    ) -> Result<String, DomainError> {
        let mut target_hosts = Vec::new();
        for raw in [domain, reality_domain] {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !target_hosts.iter().any(|h| h == trimmed) {
                target_hosts.push(trimmed.to_owned());
            }
        }

        // Step 1: Verify Cloudflare token & per-host zone access
        on_step("verify_token", JobStepStatus::Running, None);
        let cf = CloudflareClient::new(self.runner.as_ref(), cloudflare_token.to_owned())?;
        let check = cf.verify_token(&target_hosts)?;
        if !check.valid {
            let reason = check
                .domains
                .iter()
                .find(|d| !d.accessible)
                .and_then(|d| d.detail.clone())
                .or(check.detail)
                .unwrap_or_else(|| format!("Cloudflare token status: {}", check.token_status));
            let code = if check.token_status == "invalid" {
                ErrorCode::Unauthorized
            } else {
                ErrorCode::Forbidden
            };
            on_step("verify_token", JobStepStatus::Failed, Some(&reason));
            return Err(DomainError::new(code, reason));
        }
        on_step("verify_token", JobStepStatus::Done, Some("active"));

        // Step 2: Sync A / AAAA records (resolving zone per hostname)
        on_step("sync_dns", JobStepStatus::Running, None);
        for host in &target_hosts {
            let zone = match cf.discover_zone(host) {
                Ok(z) => z,
                Err(err) => {
                    on_step("sync_dns", JobStepStatus::Failed, Some(&err.detail));
                    return Err(err);
                }
            };
            if !ipv4.trim().is_empty()
                && let Err(err) = cf.upsert_record(
                    &zone,
                    &DnsRecordSpec {
                        name: host.clone(),
                        record_type: "A".into(),
                        content: ipv4.trim().to_owned(),
                    },
                )
            {
                on_step("sync_dns", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
            if let Some(v6) = ipv6.map(str::trim).filter(|s| !s.is_empty())
                && let Err(err) = cf.upsert_record(
                    &zone,
                    &DnsRecordSpec {
                        name: host.clone(),
                        record_type: "AAAA".into(),
                        content: v6.to_owned(),
                    },
                )
            {
                on_step("sync_dns", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        }
        on_step(
            "sync_dns",
            JobStepStatus::Done,
            Some(&target_hosts.join(", ")),
        );

        // Step 3: Ensure SHA-256 verified pinned acme.sh in state_dir/acme
        on_step("install_acme", JobStepStatus::Running, None);
        let acme_bin = match ensure_acme_sh(self.runner.as_ref(), &self.acme_home, acme_email) {
            Ok(p) => p,
            Err(err) => {
                on_step("install_acme", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        };
        let acme_bin_s = acme_bin
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 acme.sh path"))?;
        let acme_home_s = self
            .acme_home
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 acme home path"))?;
        on_step("install_acme", JobStepStatus::Done, Some(acme_bin_s));

        // Step 4: Issue multi-SAN EC-384 certificate via Cloudflare DNS-01
        on_step("issue_cert", JobStepStatus::Running, None);
        if let Err(err) = private_dir(cert_dir) {
            on_step("issue_cert", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        let fullchain = cert_dir.join("fullchain.pem");
        let privkey = cert_dir.join("privkey.pem");
        let fullchain_s = fullchain
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 fullchain path"))?;
        let privkey_s = privkey
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 privkey path"))?;

        // Use a safe DNS-01 propagation floor (`--dnssleep 15`) because `acme.sh` creates
        // `_acme-challenge` TXT records inside the `--issue` subprocess; extend to `20` seconds
        // if outbound UDP/53 probes indicate restricted DNS reachability.
        let mut acme_dnssleep = "15";
        if !self.resolvers.is_empty() {
            for host in &target_hosts {
                let challenge_qname = format!("_acme-challenge.{host}");
                let outcome = probe_txt_quorum_stability(
                    &challenge_qname,
                    None,
                    &self.resolvers,
                    Duration::from_millis(800),
                    Duration::from_secs(3),
                    Duration::from_millis(350),
                    Duration::from_secs(1),
                );
                if matches!(outcome, DnsQuorumOutcome::UdpBlockedFallback) {
                    acme_dnssleep = "20";
                    break;
                }
            }
        }

        let mut issue_args: Vec<String> = vec![
            "--home".into(),
            acme_home_s.into(),
            "--issue".into(),
            "--dns".into(),
            "dns_cf".into(),
            "--dnssleep".into(),
            acme_dnssleep.into(),
            "--keylength".into(),
            "ec-384".into(),
            "--server".into(),
            "letsencrypt".into(),
        ];
        for host in &target_hosts {
            issue_args.push("-d".into());
            issue_args.push(host.clone());
        }
        let mut issue = CommandSpec::new(acme_bin_s, issue_args)
            .with_timeout(Duration::from_secs(240))
            .with_allow_non_zero(true);
        issue.env.push(("HOME".into(), acme_home_s.into()));
        issue
            .env
            .push(("CF_Token".into(), cloudflare_token.trim().to_owned()));
        issue.inherit_proxy_env = true;
        let issue_out = self.runner.run(&issue)?;
        if issue_out.exit_code != 0 && issue_out.exit_code != 2 {
            let msg = format!(
                "acme.sh DNS-01 issuance failed (exit {}): {}",
                issue_out.exit_code,
                summarize_command_failure(&issue_out, Some(cloudflare_token))
            );
            on_step("issue_cert", JobStepStatus::Failed, Some(&msg));
            return Err(DomainError::new(ErrorCode::RuntimeFailed, msg));
        }
        on_step(
            "issue_cert",
            JobStepStatus::Done,
            Some(if issue_out.exit_code == 2 {
                "existing certificate valid"
            } else {
                "issued"
            }),
        );

        // Step 5: Install certificate & configure renew-hook
        on_step("install_cert", JobStepStatus::Running, None);
        let mut install = CommandSpec::new(
            acme_bin_s,
            [
                "--home",
                acme_home_s,
                "--install-cert",
                "-d",
                domain,
                "--ecc",
                "--fullchain-file",
                fullchain_s,
                "--key-file",
                privkey_s,
                "--reloadcmd",
                "/usr/local/bin/nodectl renew-hook",
            ],
        )
        .with_timeout(Duration::from_secs(60))
        .with_allow_non_zero(true);
        install.env.push(("HOME".into(), acme_home_s.into()));
        install.inherit_proxy_env = true;
        let install_out = self.runner.run(&install)?;
        if install_out.exit_code != 0 {
            let msg = format!(
                "acme.sh install-cert failed (exit {}): {}",
                install_out.exit_code,
                summarize_command_failure(&install_out, Some(cloudflare_token))
            );
            on_step("install_cert", JobStepStatus::Failed, Some(&msg));
            return Err(DomainError::new(ErrorCode::RuntimeFailed, msg));
        }
        on_step("install_cert", JobStepStatus::Done, Some(fullchain_s));

        // Step 6: Verify installed X.509 certificate chain
        on_step("verify_cert", JobStepStatus::Running, None);
        if let Err(err) = verify_certificate_chain(self.runner.as_ref(), cert_dir) {
            on_step("verify_cert", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        on_step("verify_cert", JobStepStatus::Done, Some("verified >= 24h"));

        Ok(format!("Cloudflare DNS synced + TLS issued for {domain}"))
    }

    fn provision_http01(
        &self,
        domain: &str,
        cert_dir: &Path,
        acme_email: Option<&str>,
    ) -> Result<String, DomainError> {
        let noop = |_: &str, _: JobStepStatus, _: Option<&str>| {};
        self.provision_http01_stepwise(domain, cert_dir, acme_email, &noop)
    }

    fn provision_http01_stepwise(
        &self,
        domain: &str,
        cert_dir: &Path,
        acme_email: Option<&str>,
        on_step: &StepObserver<'_>,
    ) -> Result<String, DomainError> {
        on_step("verify_token", JobStepStatus::Skipped, Some("HTTP-01 mode"));
        if self.resolvers.is_empty() {
            on_step("sync_dns", JobStepStatus::Skipped, Some("HTTP-01 mode"));
        } else {
            on_step(
                "sync_dns",
                JobStepStatus::Running,
                Some("HTTP-01 A/AAAA precheck"),
            );
            match precheck_http01_dns(domain, &self.resolvers, Duration::from_millis(800)) {
                Ok(Http01DnsPrecheck::Resolved(ips)) => {
                    let summary = ips
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    on_step("sync_dns", JobStepStatus::Done, Some(&summary));
                }
                Ok(Http01DnsPrecheck::UdpBlockedFallback | Http01DnsPrecheck::Skipped) => {
                    on_step(
                        "sync_dns",
                        JobStepStatus::Skipped,
                        Some("UDP 53 unreachable; delegating to CA validation"),
                    );
                }
                Err(err) => {
                    on_step("sync_dns", JobStepStatus::Failed, Some(&err.detail));
                    return Err(err);
                }
            }
        }
        on_step("install_acme", JobStepStatus::Running, None);
        let acme_bin = match ensure_acme_sh(self.runner.as_ref(), &self.acme_home, acme_email) {
            Ok(p) => p,
            Err(err) => {
                on_step("install_acme", JobStepStatus::Failed, Some(&err.detail));
                return Err(err);
            }
        };
        let acme_bin_s = acme_bin
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 acme.sh path"))?;
        let acme_home_s = self
            .acme_home
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 acme home path"))?;
        on_step("install_acme", JobStepStatus::Done, Some(acme_bin_s));

        on_step("issue_cert", JobStepStatus::Running, None);
        if let Err(err) = private_dir(cert_dir) {
            on_step("issue_cert", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        let fullchain = cert_dir.join("fullchain.pem");
        let privkey = cert_dir.join("privkey.pem");
        let fullchain_s = fullchain
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 fullchain path"))?;
        let privkey_s = privkey
            .to_str()
            .ok_or_else(|| DomainError::validation("non-UTF-8 privkey path"))?;

        let webroot = Path::new("/var/www/acme");
        let use_webroot = webroot.is_dir();
        let mut issue_args: Vec<String> =
            vec!["--home".into(), acme_home_s.into(), "--issue".into()];
        if use_webroot {
            issue_args.push("-w".into());
            issue_args.push(webroot.display().to_string());
        } else {
            issue_args.push("--standalone".into());
        }
        issue_args.extend([
            "-d".into(),
            domain.into(),
            "--keylength".into(),
            "ec-384".into(),
            "--server".into(),
            "letsencrypt".into(),
        ]);
        let mut issue = CommandSpec::new(acme_bin_s, issue_args)
            .with_timeout(Duration::from_secs(180))
            .with_allow_non_zero(true);
        issue.env.push(("HOME".into(), acme_home_s.into()));
        issue.inherit_proxy_env = true;
        let issue_out = self.runner.run(&issue)?;
        if issue_out.exit_code != 0 && issue_out.exit_code != 2 {
            let msg = format!(
                "acme.sh HTTP-01 issuance failed (exit {}): {}",
                issue_out.exit_code,
                summarize_command_failure(&issue_out, None)
            );
            on_step("issue_cert", JobStepStatus::Failed, Some(&msg));
            return Err(DomainError::new(ErrorCode::RuntimeFailed, msg));
        }
        on_step("issue_cert", JobStepStatus::Done, Some("issued"));

        on_step("install_cert", JobStepStatus::Running, None);
        let mut install = CommandSpec::new(
            acme_bin_s,
            [
                "--home",
                acme_home_s,
                "--install-cert",
                "-d",
                domain,
                "--ecc",
                "--fullchain-file",
                fullchain_s,
                "--key-file",
                privkey_s,
                "--reloadcmd",
                "/usr/local/bin/nodectl renew-hook",
            ],
        )
        .with_timeout(Duration::from_secs(60))
        .with_allow_non_zero(true);
        install.env.push(("HOME".into(), acme_home_s.into()));
        install.inherit_proxy_env = true;
        let install_out = self.runner.run(&install)?;
        if install_out.exit_code != 0 {
            let msg = format!(
                "acme.sh install-cert failed (exit {}): {}",
                install_out.exit_code,
                summarize_command_failure(&install_out, None)
            );
            on_step("install_cert", JobStepStatus::Failed, Some(&msg));
            return Err(DomainError::new(ErrorCode::RuntimeFailed, msg));
        }
        on_step("install_cert", JobStepStatus::Done, Some(fullchain_s));

        on_step("verify_cert", JobStepStatus::Running, None);
        if let Err(err) = verify_certificate_chain(self.runner.as_ref(), cert_dir) {
            on_step("verify_cert", JobStepStatus::Failed, Some(&err.detail));
            return Err(err);
        }
        on_step("verify_cert", JobStepStatus::Done, Some("verified >= 24h"));
        Ok(format!("HTTP-01 TLS issued for {domain}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeRunner {
        nginx_v: String,
    }

    impl ProcessRunner for FakeRunner {
        fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
            if spec.program.ends_with("nginx") {
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout: Vec::new(),
                    stderr: self.nginx_v.as_bytes().to_vec(),
                });
            }
            Ok(CommandOutput {
                exit_code: 0,
                stdout: b"ok 1.0\n".to_vec(),
                stderr: Vec::new(),
            })
        }
    }

    #[test]
    fn preflight_detects_missing_http3_and_includes_xray() {
        let tmp = tempfile::tempdir().unwrap();
        let prov = InfraDnsTlsProvisioner::new(
            Arc::new(FakeRunner {
                nginx_v: "nginx version: nginx/1.22.1\nconfigure arguments: --with-http_v2_module"
                    .into(),
            }),
            tmp.path().join("acme"),
        );
        let checks = prov.preflight_checks();
        let nginx = checks.iter().find(|c| c.name == "nginx").unwrap();
        assert!(!nginx.ok);
        assert!(
            nginx
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("http_v3_module")
        );
        assert!(checks.iter().any(|c| c.name == "xray"));
    }

    #[test]
    fn preflight_passes_nginx_when_h2_and_h3_modules_present() {
        let tmp = tempfile::tempdir().unwrap();
        let prov = InfraDnsTlsProvisioner::new(
            Arc::new(FakeRunner {
                nginx_v: "nginx version: nginx/1.28.0\nconfigure arguments: --with-http_v2_module --with-http_v3_module".into(),
            }),
            tmp.path().join("acme"),
        );
        let checks = prov.preflight_checks();
        let nginx = checks.iter().find(|c| c.name == "nginx").unwrap();
        assert!(nginx.ok);
    }

    #[test]
    fn http01_reports_issue_cert_failed_when_cert_dir_is_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let acme_home = tmp.path().join("acme");
        fs::create_dir_all(&acme_home).unwrap();
        fs::write(acme_home.join("acme.sh"), b"#!/bin/sh\n").unwrap();
        let blocking_file = tmp.path().join("not-a-dir");
        fs::write(&blocking_file, b"x").unwrap();

        let prov = InfraDnsTlsProvisioner::new(
            Arc::new(FakeRunner {
                nginx_v: String::new(),
            }),
            acme_home,
        );
        let steps: Mutex<Vec<(String, JobStepStatus)>> = Mutex::new(Vec::new());
        let observer = |id: &str, st: JobStepStatus, _detail: Option<&str>| {
            steps.lock().unwrap().push((id.to_owned(), st));
        };
        let err = prov
            .provision_http01_stepwise("node.example.com", &blocking_file, None, &observer)
            .unwrap_err();
        assert!(matches!(
            err.code,
            ErrorCode::IoError | ErrorCode::PolicyViolation
        ));
        assert!(
            steps
                .lock()
                .unwrap()
                .iter()
                .any(|(id, st)| id == "issue_cert" && *st == JobStepStatus::Failed)
        );
    }

    #[test]
    fn http01_uses_ec384_keylength_for_acme_sh_3_1_8_compatibility() {
        struct CaptureRunner {
            calls: Mutex<Vec<Vec<String>>>,
        }
        impl ProcessRunner for CaptureRunner {
            fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, DomainError> {
                self.calls.lock().unwrap().push(spec.args.clone());
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: b"ok\n".to_vec(),
                    stderr: Vec::new(),
                })
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let acme_home = tmp.path().join("acme");
        let cert_dir = tmp.path().join("cert");
        fs::create_dir_all(&acme_home).unwrap();
        fs::write(acme_home.join("acme.sh"), b"#!/bin/sh\n").unwrap();

        let runner = Arc::new(CaptureRunner {
            calls: Mutex::new(Vec::new()),
        });
        let prov = InfraDnsTlsProvisioner::new(runner.clone(), acme_home);
        let _ = prov.provision_http01("node.example.com", &cert_dir, None);

        let calls = runner.calls.lock().unwrap();
        let issue_call = calls
            .iter()
            .find(|args| args.iter().any(|a| a == "--issue"))
            .expect("expected --issue invocation");
        assert!(
            issue_call
                .windows(2)
                .any(|w| w == ["--keylength", "ec-384"])
        );
        assert!(!issue_call.iter().any(|a| a == "ec-256"));
    }

    #[test]
    fn rfc1035_wire_codec_parses_compressed_txt_a_aaaa_and_rejects_pointer_cycles() {
        let tx_id = 0xBEEFu16;
        let query =
            encode_rfc1035_query(tx_id, "_acme-challenge.node.example.com.", QTYPE_TXT).unwrap();
        assert_eq!(&query[0..2], &tx_id.to_be_bytes());

        // Build a valid compressed RFC 1035 response containing a 2-chunk TXT record + A record.
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x02; // ANCOUNT = 2

        // Answer 1: compressed owner pointer 0xC00C -> question qname, TXT "token-" + "part2"
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_TXT.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        let txt_rdata = [
            6u8, b't', b'o', b'k', b'e', b'n', b'-', 5u8, b'p', b'a', b'r', b't', b'2',
        ];
        resp.extend_from_slice(&(txt_rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&txt_rdata);

        // Answer 2: compressed owner pointer 0xC00C, A 203.0.113.10
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[203, 0, 113, 10]);

        let parsed = parse_rfc1035_response(&resp, tx_id).unwrap();
        assert_eq!(parsed.rcode, 0);
        assert_eq!(
            parsed.answers,
            vec![
                DnsAnswerRecord::Txt("token-part2".into()),
                DnsAnswerRecord::A(Ipv4Addr::new(203, 0, 113, 10)),
            ]
        );
        // Wrong TX ID must be rejected.
        assert!(parse_rfc1035_response(&resp, 0x1111).is_err());

        // Malicious self-referencing compression pointer `0xC0 0x0C` at offset 12 must fail closed.
        let mut cyclic = vec![0u8; 12];
        cyclic[0..2].copy_from_slice(&tx_id.to_be_bytes());
        cyclic[2] = 0x80;
        cyclic[5] = 1; // QDCOUNT = 1
        cyclic.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01]);
        assert!(parse_rfc1035_response(&cyclic, tx_id).is_err());
    }

    #[test]
    fn quorum_decision_requires_two_consecutive_two_thirds_rounds_and_handles_udp_block() {
        // Round 0: [true, true, false] (2/3 -> streak 1)
        // Round 1: [true, false, false] (1/3 -> streak resets to 0!)
        // Round 2: [true, false, true] (2/3 -> streak 1)
        // Round 3: [false, true, true] (2/3 -> streak 2 -> Converged!)
        let script = [
            [true, true, false],
            [true, false, false],
            [true, false, true],
            [false, true, true],
        ];
        let mut round = 0usize;
        let mut calls = 0usize;
        let outcome = probe_quorum_with(
            3,
            2,
            Duration::from_secs(2),
            Duration::ZERO,
            Duration::ZERO,
            |idx| {
                let r = round;
                calls += 1;
                if idx == 2 {
                    round += 1;
                }
                Ok(script[r][idx])
            },
        );
        assert_eq!(
            outcome,
            DnsQuorumOutcome::Converged {
                rounds: 2,
                matched_resolvers: 2
            }
        );
        assert_eq!(calls, 12);

        // All 3 resolvers fail UDP I/O -> immediate UdpBlockedFallback!
        let blocked = probe_quorum_with(
            3,
            2,
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::ZERO,
            |_| Err(DomainError::new(ErrorCode::IoError, "network unreachable")),
        );
        assert_eq!(blocked, DnsQuorumOutcome::UdpBlockedFallback);
    }

    #[test]
    fn live_local_udp_resolvers_verify_txt_quorum_and_http01_precheck() {
        fn spawn_mock_dns(
            txt: Option<&'static str>,
            a_ip: Option<[u8; 4]>,
            rcode: u8,
            max_reqs: usize,
        ) -> SocketAddr {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = sock.local_addr().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            thread::spawn(move || {
                let mut buf = [0u8; 512];
                for _ in 0..max_reqs {
                    let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                        break;
                    };
                    if n < 12 {
                        continue;
                    }
                    let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
                    let mut reply = buf[..n].to_vec();
                    reply[2] = 0x81;
                    reply[3] = 0x80 | (rcode & 0x0F);
                    if rcode == 0 {
                        if qtype == QTYPE_TXT
                            && let Some(t) = txt
                        {
                            reply[6..8].copy_from_slice(&1u16.to_be_bytes());
                            reply.extend_from_slice(&[0xC0, 0x0C]);
                            reply.extend_from_slice(&QTYPE_TXT.to_be_bytes());
                            reply.extend_from_slice(&1u16.to_be_bytes());
                            reply.extend_from_slice(&30u32.to_be_bytes());
                            let tb = t.as_bytes();
                            reply.extend_from_slice(&((tb.len() + 1) as u16).to_be_bytes());
                            reply.push(tb.len() as u8);
                            reply.extend_from_slice(tb);
                        } else if qtype == QTYPE_A
                            && let Some(ip) = a_ip
                        {
                            reply[6..8].copy_from_slice(&1u16.to_be_bytes());
                            reply.extend_from_slice(&[0xC0, 0x0C]);
                            reply.extend_from_slice(&QTYPE_A.to_be_bytes());
                            reply.extend_from_slice(&1u16.to_be_bytes());
                            reply.extend_from_slice(&30u32.to_be_bytes());
                            reply.extend_from_slice(&4u16.to_be_bytes());
                            reply.extend_from_slice(&ip);
                        }
                    }
                    let _ = sock.send_to(&reply, peer);
                }
            });
            addr
        }

        // 2 resolvers have matching TXT, 1 resolver is NXDOMAIN -> 2/3 quorum converges in 2 rounds!
        let r1 = spawn_mock_dns(Some("acme-validation-123"), Some([203, 0, 113, 10]), 0, 4);
        let r2 = spawn_mock_dns(Some("acme-validation-123"), Some([203, 0, 113, 10]), 0, 4);
        let r3 = spawn_mock_dns(None, None, 3, 4);
        let res = probe_txt_quorum_stability(
            "_acme-challenge.node.example.com",
            Some("acme-validation-123"),
            &[r1, r2, r3],
            Duration::from_millis(250),
            Duration::from_secs(2),
            Duration::from_millis(10),
            Duration::ZERO,
        );
        assert_eq!(
            res,
            DnsQuorumOutcome::Converged {
                rounds: 2,
                matched_resolvers: 2
            }
        );

        // HTTP-01 precheck succeeds when public RFC 5737 IPv4 is returned, and fails fast on NXDOMAIN quorum.
        let ok_check = precheck_http01_dns(
            "node.example.com",
            &[r1, r2, r3],
            Duration::from_millis(250),
        )
        .unwrap();
        assert_eq!(
            ok_check,
            Http01DnsPrecheck::Resolved(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))])
        );

        let nx1 = spawn_mock_dns(None, None, 3, 2);
        let nx2 = spawn_mock_dns(None, None, 3, 2);
        let nx3 = spawn_mock_dns(None, None, 3, 2);
        let err = precheck_http01_dns(
            "missing.example.com",
            &[nx1, nx2, nx3],
            Duration::from_millis(250),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
    }
}
