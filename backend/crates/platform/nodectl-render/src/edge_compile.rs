use nodectl_contracts::{
    Config,
    edge::{
        EdgeBackend, EdgeCertRef, EdgeLocation, EdgeLogPolicy, EdgeMatchKind, EdgeSite,
        EdgeSiteKind, LoopbackProxyProfile, LoopbackProxyProtocol, adapt_legacy_v1_to_edge,
        match_priority_rank,
    },
    spi::NginxFragments,
};

const SHARE_SOCKET: &str = "/run/nodectl-share/api.sock";

fn https_port_suffix(port: u16) -> String {
    if port == 443 {
        String::new()
    } else {
        format!(":{port}")
    }
}

fn infer_mime_type(file: &str) -> Option<&'static str> {
    if file.ends_with(".html") || file.ends_with(".htm") {
        Some("text/html")
    } else if file.ends_with(".css") {
        Some("text/css")
    } else if file.ends_with(".js") || file.ends_with(".mjs") {
        Some("application/javascript")
    } else if file.ends_with(".json") {
        Some("application/json")
    } else if file.ends_with(".txt") {
        Some("text/plain")
    } else if file.ends_with(".svg") {
        Some("image/svg+xml")
    } else {
        None
    }
}

fn location_header(match_kind: EdgeMatchKind, path: &str) -> String {
    match match_kind {
        EdgeMatchKind::Exact => format!("location = {path}"),
        EdgeMatchKind::PrefixPriority => format!("location ^~ {path}"),
        EdgeMatchKind::Prefix => format!("location {path}"),
    }
}

fn location_has_extras(loc: &EdgeLocation) -> bool {
    !loc.ip_allow.is_empty()
        || !loc.ip_deny.is_empty()
        || loc.gzip_override.is_some()
        || !loc.custom_headers.is_empty()
}

fn push_location_extras(lines: &mut Vec<String>, loc: &EdgeLocation) {
    for cidr in &loc.ip_allow {
        lines.push(format!("            allow {cidr};"));
    }
    for entry in &loc.ip_deny {
        lines.push(format!("            deny {entry};"));
    }
    if let Some(gzip) = loc.gzip_override {
        lines.push(format!(
            "            gzip {};",
            if gzip { "on" } else { "off" }
        ));
    }
    for hdr in &loc.custom_headers {
        lines.push(format!(
            "            add_header {} \"{}\" always;",
            hdr.name, hdr.value
        ));
    }
}

fn render_location(loc: &EdgeLocation) -> String {
    let hdr = location_header(loc.match_kind, &loc.path);
    let has_extras = location_has_extras(loc);
    match &loc.backend {
        EdgeBackend::StaticDir {
            root,
            file,
            index,
            spa_fallback,
            cache_control,
            attachment_filename,
            max_ranges,
            disable_gzip,
        } => {
            if !has_extras
                && let Some(f) = file
                && attachment_filename.is_none()
                && max_ranges.is_none()
                && !*disable_gzip
            {
                let mut parts = vec![format!("root {root};"), format!("try_files /{f} =404;")];
                if let Some(mime) = infer_mime_type(f) {
                    parts.push(format!("default_type {mime};"));
                }
                if let Some(cc) = cache_control {
                    parts.push(format!("add_header Cache-Control '{cc}' always;"));
                }
                return format!("        {hdr} {{ {} }}", parts.join(" "));
            }
            let mut lines = Vec::new();
            lines.push(format!("        {hdr} {{"));
            if attachment_filename.is_some() {
                lines.push("            limit_conn website_connections 8;".into());
                lines.push("            limit_conn_status 429;".into());
            }
            lines.push(format!("            root {root};"));
            if let Some(f) = file {
                lines.push(format!("            try_files /{f} =404;"));
                if let Some(mime) = infer_mime_type(f) {
                    lines.push(format!("            default_type {mime};"));
                }
            } else {
                lines.push(format!("            index {index};"));
                let fallback = if *spa_fallback {
                    if loc.path == "/" {
                        format!("/{index}")
                    } else {
                        format!("{}{index}", loc.path)
                    }
                } else {
                    "=404".to_owned()
                };
                lines.push(format!("            try_files $uri $uri/ {fallback};"));
            }
            if *disable_gzip && loc.gzip_override.is_none() {
                lines.push("            gzip off;".into());
            }
            if let Some(mr) = max_ranges {
                lines.push(format!("            max_ranges {mr};"));
            }
            if let Some(cc) = cache_control {
                lines.push(format!(
                    "            add_header Cache-Control '{cc}' always;"
                ));
            }
            if let Some(att) = attachment_filename {
                lines.push(format!(
                    "            add_header Content-Disposition 'attachment; filename=\"{att}\"';"
                ));
            }
            push_location_extras(&mut lines, loc);
            lines.push("        }".into());
            lines.join("\n")
        }
        EdgeBackend::LoopbackProxy {
            upstream_port,
            protocol,
            strip_prefix,
            websocket,
            streaming,
            max_body_mib,
            read_timeout_secs,
            profile,
        } => {
            let pass_suffix = if *strip_prefix { "/" } else { "" };
            let timeout = read_timeout_secs.unwrap_or(60).clamp(5, 3600);
            let max_body = match max_body_mib {
                Some(0) => "0".to_owned(),
                Some(m) => format!("{m}m"),
                None => "64m".to_owned(),
            };

            match profile {
                LoopbackProxyProfile::Librespeed => {
                    let prefix = loc.path.trim_end_matches('/');
                    let mut lines = vec![
                        format!("        location = {prefix}/getIP.php {{ return 404; }}"),
                        format!("        location = {prefix}/getIP {{ return 404; }}"),
                        format!("        location = {prefix}/backend/getIP.php {{ return 404; }}"),
                        format!("        location = {prefix}/backend/getIP {{ return 404; }}"),
                        format!("        {hdr} {{"),
                        "            limit_conn website_connections 32;".into(),
                        "            limit_conn_status 429;".into(),
                        format!(
                            "            proxy_pass http://127.0.0.1:{upstream_port}{pass_suffix};"
                        ),
                        "            proxy_set_header Host $host;".into(),
                        "            proxy_set_header X-Real-IP $remote_addr;".into(),
                        "            proxy_set_header X-Forwarded-For $remote_addr;".into(),
                        "            proxy_request_buffering off;".into(),
                        "            proxy_buffering off;".into(),
                        "            proxy_max_temp_file_size 0;".into(),
                        format!("            client_max_body_size {max_body};"),
                        format!("            client_body_timeout {timeout}s;"),
                        format!("            proxy_read_timeout {timeout}s;"),
                        format!("            proxy_send_timeout {timeout}s;"),
                    ];
                    if loc.gzip_override.is_none() {
                        lines.push("            gzip off;".into());
                    }
                    lines.push("            add_header Cache-Control no-store always;".into());
                    push_location_extras(&mut lines, loc);
                    lines.push("        }".into());
                    lines.join("\n")
                }
                LoopbackProxyProfile::Openlist => {
                    let body = match max_body_mib {
                        Some(0) | None => "0".to_owned(),
                        Some(m) => format!("{m}m"),
                    };
                    let ol_timeout = read_timeout_secs.unwrap_or(3600).clamp(5, 3600);
                    let mut extra_lines = Vec::new();
                    push_location_extras(&mut extra_lines, loc);
                    let extra_block = if extra_lines.is_empty() {
                        String::new()
                    } else {
                        format!("\n{}", extra_lines.join("\n"))
                    };
                    format!(
                        r#"        {hdr} {{
            if (-f /var/lib/nodectl-web-guard/active) {{ return 503; }}
            limit_conn website_connections 32;
            limit_conn_status 429;
            proxy_pass http://127.0.0.1:{upstream_port}{pass_suffix};
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
            client_max_body_size {body};
            client_body_timeout {ol_timeout}s;
            proxy_request_buffering off;
            proxy_buffering off;
            proxy_max_temp_file_size 0;
            proxy_read_timeout {ol_timeout}s;
            proxy_send_timeout {ol_timeout}s;
            add_header Referrer-Policy no-referrer always;
            add_header X-Content-Type-Options nosniff always;{extra_block}
            location ~ ^/(d|p|ad|ap|ae|sd|sad|dav|s3)(/|$) {{
                if (-f /var/lib/nodectl-web-guard/active) {{ return 503; }}
                proxy_pass http://127.0.0.1:{upstream_port};
                proxy_hide_header Content-Disposition;
                add_header Content-Disposition attachment always;
                add_header Content-Security-Policy "sandbox; default-src 'none'; frame-ancestors 'none'" always;
                add_header X-Content-Type-Options nosniff always;
                add_header Referrer-Policy no-referrer always;
            }}
            location ~ ^/api/auth/(login|login/hash|login/ldap)$ {{
                if (-f /var/lib/nodectl-web-guard/active) {{ return 503; }}
                proxy_pass http://127.0.0.1:{upstream_port};
                limit_req zone=website_auth burst=5 nodelay;
                limit_req_status 429;
            }}
        }}"#
                    )
                }
                LoopbackProxyProfile::Standard => {
                    let mut lines = Vec::new();
                    lines.push(format!("        {hdr} {{"));
                    match protocol {
                        LoopbackProxyProtocol::Http => {
                            lines.push(format!(
                                "            proxy_pass http://127.0.0.1:{upstream_port}{pass_suffix};"
                            ));
                            lines.push("            proxy_http_version 1.1;".into());
                            lines.push("            proxy_set_header Host $host;".into());
                            lines.push(
                                "            proxy_set_header X-Real-IP $remote_addr;".into(),
                            );
                            lines.push(
                                "            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"
                                    .into(),
                            );
                            lines.push(
                                "            proxy_set_header X-Forwarded-Proto $scheme;".into(),
                            );
                            if *websocket {
                                lines.push(
                                    "            proxy_set_header Upgrade $http_upgrade;".into(),
                                );
                                lines.push(
                                    "            proxy_set_header Connection \"upgrade\";".into(),
                                );
                            }
                            if *streaming {
                                lines.push("            proxy_buffering off;".into());
                                lines.push("            proxy_request_buffering off;".into());
                            }
                            lines.push(format!("            client_max_body_size {max_body};"));
                            lines.push(format!("            proxy_read_timeout {timeout}s;"));
                            lines.push(format!("            proxy_send_timeout {timeout}s;"));
                        }
                        LoopbackProxyProtocol::Https => {
                            lines.push(format!(
                                "            proxy_pass https://127.0.0.1:{upstream_port}{pass_suffix};"
                            ));
                            lines.push("            proxy_ssl_verify off;".into());
                            lines.push("            proxy_http_version 1.1;".into());
                            lines.push("            proxy_set_header Host $host;".into());
                            lines.push(
                                "            proxy_set_header X-Real-IP $remote_addr;".into(),
                            );
                            lines.push(
                                "            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"
                                    .into(),
                            );
                            lines.push(
                                "            proxy_set_header X-Forwarded-Proto $scheme;".into(),
                            );
                            if *websocket {
                                lines.push(
                                    "            proxy_set_header Upgrade $http_upgrade;".into(),
                                );
                                lines.push(
                                    "            proxy_set_header Connection \"upgrade\";".into(),
                                );
                            }
                            if *streaming {
                                lines.push("            proxy_buffering off;".into());
                                lines.push("            proxy_request_buffering off;".into());
                            }
                            lines.push(format!("            client_max_body_size {max_body};"));
                            lines.push(format!("            proxy_read_timeout {timeout}s;"));
                            lines.push(format!("            proxy_send_timeout {timeout}s;"));
                        }
                        LoopbackProxyProtocol::Grpc => {
                            lines.push(format!(
                                "            grpc_pass grpc://127.0.0.1:{upstream_port};"
                            ));
                            lines.push("            grpc_set_header Host $host;".into());
                            lines
                                .push("            grpc_set_header X-Real-IP $remote_addr;".into());
                            lines.push(
                                "            grpc_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"
                                    .into(),
                            );
                            lines.push(format!("            client_max_body_size {max_body};"));
                            lines.push(format!("            grpc_read_timeout {timeout}s;"));
                            lines.push(format!("            grpc_send_timeout {timeout}s;"));
                        }
                    }
                    push_location_extras(&mut lines, loc);
                    lines.push("        }".into());
                    lines.join("\n")
                }
            }
        }
        EdgeBackend::Redirect { status, target_url } => {
            if !has_extras {
                return format!("        {hdr} {{ return {status} {target_url}; }}");
            }
            let mut lines = vec![format!("        {hdr} {{")];
            push_location_extras(&mut lines, loc);
            lines.push(format!("            return {status} {target_url};"));
            lines.push("        }".into());
            lines.join("\n")
        }
        EdgeBackend::Status {
            code,
            body,
            content_type,
        } => {
            if !has_extras {
                let mut parts = Vec::new();
                if let Some(ct) = content_type {
                    parts.push(format!("default_type {ct};"));
                }
                if let Some(b) = body {
                    parts.push(format!("return {code} '{b}';"));
                } else {
                    parts.push(format!("return {code};"));
                }
                return format!("        {hdr} {{ {} }}", parts.join(" "));
            }
            let mut lines = vec![format!("        {hdr} {{")];
            push_location_extras(&mut lines, loc);
            if let Some(ct) = content_type {
                lines.push(format!("            default_type {ct};"));
            }
            if let Some(b) = body {
                lines.push(format!("            return {code} '{b}';"));
            } else {
                lines.push(format!("            return {code};"));
            }
            lines.push("        }".into());
            lines.join("\n")
        }
    }
}

fn render_listeners(c: &Config, is_default_server: bool) -> String {
    let addresses = if c.node.ipv6.is_empty() {
        vec![""]
    } else {
        vec!["", "[::]:"]
    };
    let mut lines = Vec::new();
    for addr in addresses {
        let suffix = if is_default_server {
            " default_server"
        } else {
            ""
        };
        lines.push(format!(
            "        listen {addr}{} ssl{suffix};",
            c.ports.https
        ));
        if c.tls.http3 {
            lines.push(format!(
                "        listen {addr}{} quic{}{suffix};",
                c.ports.https,
                if is_default_server { " reuseport" } else { "" }
            ));
        }
    }
    lines.join("\n")
}

/// Render a single `EdgeSite` as a standalone Nginx `server { ... }` block.
pub fn compile_edge_site_block(
    c: &Config,
    site: &EdgeSite,
    fragments: &NginxFragments,
    transport_blocks: &[String],
) -> String {
    let is_default = site.site_kind == EdgeSiteKind::IpDefault;
    let mut lines = Vec::new();
    lines.push("    server {".to_owned());
    lines.push(render_listeners(c, is_default));
    lines.push(format!("        server_name {};", site.hostnames.join(" ")));

    match site.log_policy {
        EdgeLogPolicy::Standard => {}
        EdgeLogPolicy::Safe => {
            lines.push("        error_log /dev/null;".into());
        }
        EdgeLogPolicy::Off => {
            lines.push("        access_log off;".into());
            lines.push("        error_log /dev/null;".into());
        }
    }

    match site.certificate_ref {
        EdgeCertRef::Domain => {
            lines.push(format!(
                "        ssl_certificate {}/fullchain.pem;",
                c.tls.domain_cert_dir
            ));
            lines.push(format!(
                "        ssl_certificate_key {}/privkey.pem;",
                c.tls.domain_cert_dir
            ));
        }
        EdgeCertRef::Ip => {
            lines.push(format!(
                "        ssl_certificate {}/fullchain.pem;",
                c.tls.ip_cert_dir
            ));
            lines.push(format!(
                "        ssl_certificate_key {}/privkey.pem;",
                c.tls.ip_cert_dir
            ));
        }
        EdgeCertRef::RejectHandshake => {
            lines.push("        ssl_reject_handshake on;".into());
            lines.push("        return 421;".into());
            lines.push("    }".into());
            return lines.join("\n");
        }
    }

    if c.tls.http3 && site.http3_alt_svc {
        lines.push(format!(
            "        add_header Alt-Svc 'h3=\":{}\"; ma={}' always;",
            c.ports.https, c.tls.alt_svc_max_age
        ));
    }

    // Tier-1 anti-lockout /nc/ console include on Primary site
    if site.site_kind == EdgeSiteKind::Primary && c.shared_console {
        lines.push("        include /etc/nodectl-admin/shared.d/*.conf;".into());
    }

    // Tier-1 /nodes/ share distribution routes
    match site.site_kind {
        EdgeSiteKind::IpDefault => {
            if c.distribution.is_some() {
                lines.push("        location ^~ /nodes/ { access_log off; return 404; }".into());
            }
        }
        EdgeSiteKind::Primary => {
            if let Some(share_route) = &fragments.share_route {
                if !share_route.trim().is_empty() {
                    lines.push(format!("        {share_route}"));
                }
            } else if c.distribution.is_some() {
                lines.push("        location ^~ /nodes/ { access_log off; return 404; }".into());
            }
        }
        EdgeSiteKind::Companion => {
            if c.distributes() {
                let port = https_port_suffix(c.ports.https);
                lines.push(format!(
                    "        location = /nodes/ {{ return 302 https://{}{port}/nodes/; }}",
                    c.node.domain
                ));
                lines.push("        location ^~ /nodes/ { return 404; }".into());
                for format in ["xray", "mihomo"] {
                    lines.push(format!(
                        "        location = /nodes/sub/{format} {{\n            limit_req zone=node_distribution burst=10 nodelay;\n            limit_conn node_distribution_connections 10;\n            proxy_pass http://unix:{SHARE_SOCKET};\n            proxy_set_header Host $host;\n            proxy_set_header X-Forwarded-Proto https;\n        }}"
                    ));
                }
            }
        }
        EdgeSiteKind::Custom => {}
    }

    // SharedHttps UDS transport locations
    if site.attach_shared_inbounds {
        for block in transport_blocks {
            if !block.trim().is_empty() {
                lines.push(block.clone());
            }
        }
    }

    // Sort enabled EdgeLocations by Nginx precedence: Exact -> PrefixPriority -> Prefix (longest first) -> Fallback /
    let mut locs: Vec<&EdgeLocation> = site.locations.iter().filter(|l| l.enabled).collect();
    locs.sort_by(|a, b| {
        match_priority_rank(a.match_kind, &a.path)
            .cmp(&match_priority_rank(b.match_kind, &b.path))
            .then_with(|| b.path.len().cmp(&a.path.len()))
            .then_with(|| a.path.cmp(&b.path))
    });

    for loc in locs {
        lines.push(render_location(loc));
    }

    lines.push("    }".into());
    lines.join("\n")
}

/// Pure deterministic `nginx.conf` compiler for `TEMPLATE_VERSION = "8"`.
pub fn compile_nginx_from_edge(c: &Config, fragments: &NginxFragments) -> String {
    let edge = adapt_legacy_v1_to_edge(c);
    let mut transport_blocks = crate::inbound_compile::compile_nginx_transports(c);
    transport_blocks.extend(fragments.transport_routes.iter().cloned());

    let safe_logs = c.distribution.is_some()
        || fragments.force_safe_log_format
        || edge
            .sites
            .iter()
            .any(|s| s.enabled && s.log_policy == EdgeLogPolicy::Safe);

    let needs_web_zones = edge.sites.iter().filter(|s| s.enabled).any(|s| {
        s.locations
            .iter()
            .filter(|l| l.enabled)
            .any(|l| match &l.backend {
                EdgeBackend::LoopbackProxy { profile, .. } => matches!(
                    profile,
                    LoopbackProxyProfile::Librespeed | LoopbackProxyProfile::Openlist
                ),
                EdgeBackend::StaticDir {
                    attachment_filename,
                    ..
                } => attachment_filename.is_some(),
                _ => false,
            })
    });

    let addresses = if c.node.ipv6.is_empty() {
        vec![""]
    } else {
        vec!["", "[::]:"]
    };
    let http_listen = addresses
        .iter()
        .map(|a| format!("        listen {a}{} default_server;", c.ports.http))
        .collect::<Vec<_>>()
        .join("\n");
    let redirect_port = https_port_suffix(c.ports.https);

    let mut out = Vec::new();
    out.push("# Generated by nodectl; edit node.toml and render a new release.".to_owned());
    out.push(format!("user {};", c.runtime.nginx_user));
    out.push("worker_processes auto;".into());
    out.push("pid /run/nginx.pid;".into());
    out.push(format!(
        "error_log {}/nginx/error.log warn;",
        c.runtime.log_root
    ));
    out.push("events { worker_connections 4096; }".into());
    out.push("http {".into());
    out.push(
        r#"    types {
        text/html html htm;
        text/css css;
        application/javascript js mjs;
        application/json json;
        image/svg+xml svg;
        image/png png;
        image/jpeg jpg jpeg;
        image/x-icon ico;
        font/woff2 woff2;
        text/plain txt;
    }
    default_type application/octet-stream;"#
            .into(),
    );

    if safe_logs {
        out.push(
            "    log_format node_safe '$remote_addr [$time_local] \"$request_method $uri\" $status $body_bytes_sent';"
                .into(),
        );
        out.push(format!(
            "    access_log {}/nginx/access.log node_safe;",
            c.runtime.log_root
        ));
    } else {
        out.push(format!(
            "    access_log {}/nginx/access.log;",
            c.runtime.log_root
        ));
    }

    if c.distributes() {
        out.push(
            "    limit_req_zone $binary_remote_addr zone=node_distribution:1m rate=5r/s;".into(),
        );
        out.push(
            "    limit_conn_zone $binary_remote_addr zone=node_distribution_connections:1m;".into(),
        );
    }
    if c.shared_console {
        out.push("    limit_req_zone $binary_remote_addr zone=nc_requests:1m rate=10r/s;".into());
        out.push("    limit_req_zone $binary_remote_addr zone=nc_login:1m rate=10r/m;".into());
    }
    if needs_web_zones {
        out.push("    limit_conn_zone $binary_remote_addr zone=website_connections:10m;".into());
        out.push("    limit_req_zone $binary_remote_addr zone=website_auth:10m rate=2r/s;".into());
    }
    for limit in &fragments.http_limits {
        if !limit.trim().is_empty() {
            out.push(format!("    {limit}"));
        }
    }

    out.push("    sendfile on;".into());
    out.push("    ssl_protocols TLSv1.3;".into());
    if c.tls.http2 {
        out.push("    http2 on;".into());
    }
    if c.tls.http3 {
        out.push("    http3 on;".into());
    }

    // Port 80 HTTP ACME challenge + HTTPS 301 redirect
    let mut http_server = vec![
        "    server {".to_owned(),
        http_listen,
        "        server_name _;".into(),
    ];
    if c.distribution.is_some() {
        http_server.push("        error_log /dev/null;".into());
        http_server.push("        location ^~ /nodes/ { access_log off; return 404; }".into());
    }
    http_server
        .push("        location ^~ /.well-known/acme-challenge/ { root /var/www/acme; }".into());
    http_server.push(format!(
        "        location / {{ return 301 https://$host{redirect_port}$request_uri; }}"
    ));
    http_server.push("    }".into());
    out.push(http_server.join("\n"));

    // Optional auth_portal 421 sinkhole
    if let Some(auth_host) = c.auth_domain() {
        out.push(format!(
            "    server {{\n{}\n        server_name {auth_host};\n        ssl_reject_handshake on;\n        return 421;\n    }}",
            render_listeners(c, false)
        ));
    }

    // Compiled EdgeSites in deterministic order
    for site in &edge.sites {
        if !site.enabled {
            continue;
        }
        out.push(compile_edge_site_block(
            c,
            site,
            fragments,
            &transport_blocks,
        ));
    }

    out.push("}".into());
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{render_files, render_xray};
    use nodectl_contracts::{
        Secrets, ValidatedConfig,
        config::{
            Clients, Distribution, Node, Ports, Reality, Runtime, Tls, Transport, Warp,
            WebServices, Website, Ws, Xhttp, XrayDnsConfig, XrayDnsQueryStrategy, XrayDnsServer,
            XrayDomainMatcher, XrayDomainStrategy, XrayLogLevel, XrayRuntimeConfig,
        },
        edge::{
            EdgeEdit, EdgeResponseHeader, apply_edge_edits, materialize_legacy_v1_into_edge,
            seed_edge_location_uuid, seed_edge_site_uuid,
        },
    };
    use std::collections::BTreeMap;

    fn sample_cfg_and_secrets() -> (Config, Secrets) {
        let cfg = Config {
            schema_version: 1,
            node: Node {
                domain: "speedtest.example.com".into(),
                aliases: vec![],
                reality_domain: "files.example.com".into(),
                ipv4: "203.0.113.10".into(),
                ipv6: "2001:db8::10".into(),
            },
            ports: Ports {
                http: 80,
                https: 443,
                reality: 8443,
            },
            transport: Transport {
                xhttp: Xhttp {
                    path: "/assets/modules/6b91d4e8a37fc205/stream/".into(),
                    mode: "stream-one".into(),
                    socket: "/tmp/vless-xhttp.socket".into(),
                },
                ws: Ws {
                    path: "/api/events/c84f20a7d693be51/channel".into(),
                    socket: "/tmp/vless-ws.socket".into(),
                },
                reality: Reality {
                    path: "/assets/modules/a720d96c1e58fb34/stream/".into(),
                    mode: "stream-one".into(),
                },
            },
            tls: Tls {
                protocols: vec!["TLSv1.3".into()],
                http2: true,
                http3: true,
                alt_svc_max_age: 86400,
                domain_cert_dir: "/etc/ssl/dmit/domain".into(),
                ip_cert_dir: "/etc/ssl/dmit/ip".into(),
            },
            website: Website {
                root: "/var/www/html".into(),
                reserved_paths: vec!["/.well-known/".into()],
            },
            runtime: Runtime {
                xray_binary: "/usr/local/bin/xray".into(),
                nginx_binary: "/usr/sbin/nginx".into(),
                usque_binary: "/usr/local/bin/usque".into(),
                xray_user: "xray".into(),
                nginx_user: "www-data".into(),
                log_root: "/var/log".into(),
            },
            clients: Clients {
                xhttp_weight: 80,
                ws_weight: 15,
                reality_weight: 5,
                fingerprint_weights: BTreeMap::from([("chrome".into(), 5)]),
            },
            warp: Warp {
                enabled: false,
                config_file: "/etc/usque/config.json".into(),
                take_over_default_route: false,
            },
            vless: None,
            distribution: Some(Distribution {
                enabled: true,
                ..Default::default()
            }),
            cn_warp: None,
            web_services: Some(WebServices::default_managed(true)),
            management: None,
            auth_portal: None,
            shared_console: true,
            preset: Some("dmit".into()),
            policy: None,
            edge: None,
            xray: None,
        };
        let secrets = Secrets {
            xhttp_uuid: "10a6cfe1-d381-4c46-865e-998b28b801a1".into(),
            ws_uuid: "20a6cfe1-d381-4c46-865e-998b28b801a2".into(),
            reality_uuid: "30a6cfe1-d381-4c46-865e-998b28b801a3".into(),
            reality_private_key: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".into(),
            reality_short_id: "0123456789abcdef".into(),
            vless: None,
            upstreams: BTreeMap::new(),
            inbounds: BTreeMap::new(),
            master_seed: None,
        };
        (cfg, secrets)
    }

    #[test]
    fn v7_snapshot_ignores_edge_and_xray_while_v8_compiles_both_deterministically() {
        let (base_cfg, secrets) = sample_cfg_and_secrets();
        let base_val = ValidatedConfig::try_new(base_cfg.clone(), secrets.clone()).unwrap();
        let v7_base = render_files(&base_val, &[], "7").unwrap();

        let mut cfg = base_cfg;
        materialize_legacy_v1_into_edge(&mut cfg);
        let companion_id = seed_edge_site_uuid("companion-openlist");
        apply_edge_edits(&mut cfg, &[EdgeEdit::DeleteSite { id: companion_id }]).unwrap();
        cfg.xray = Some(XrayRuntimeConfig {
            log_level: XrayLogLevel::Info,
            domain_strategy: XrayDomainStrategy::AsIs,
            domain_matcher: XrayDomainMatcher::Linear,
            stats_enabled: true,
            dns: Some(XrayDnsConfig {
                enabled: true,
                query_strategy: XrayDnsQueryStrategy::UseIPv4,
                disable_cache: true,
                disable_fallback: false,
                disable_fallback_if_match: false,
                tag: Some("dns-in".into()),
                servers: vec![XrayDnsServer {
                    address: "https://1.1.1.1/dns-query".into(),
                    port: None,
                    domains: vec![],
                    expect_ips: vec![],
                    skip_fallback: false,
                }],
                hosts: BTreeMap::from([("example.internal".into(), "127.0.0.1".into())]),
            }),
        });

        let val = ValidatedConfig::try_new(cfg, secrets).unwrap();

        // v7 xray.json and nginx.conf remain 100% byte-identical!
        let v7_with_ext = render_files(&val, &[], "7").unwrap();
        assert_eq!(v7_base["nginx.conf"], v7_with_ext["nginx.conf"]);
        assert_eq!(v7_base["xray.json"], v7_with_ext["xray.json"]);

        // v8 compiles materialized EdgeSites (omitting deleted companion) and never emits `alias`
        let v8 = render_files(&val, &[], "8").unwrap();
        let nginx = std::str::from_utf8(&v8["nginx.conf"]).unwrap();
        assert!(nginx.contains("server_name speedtest.example.com;"));
        assert!(!nginx.contains("server_name files.example.com;"));
        assert!(
            !nginx.contains("alias "),
            "v8 edge compiler must never emit alias"
        );
        // Single quic reuseport per address family (IPv4 + IPv6 = 2 total on IpDefault only)
        assert_eq!(nginx.matches("quic reuseport").count(), 2);

        // v8 xray.json applies XrayRuntimeConfig overrides cleanly
        let v8_xray = render_xray(&val, &[], "8").unwrap();
        assert_eq!(v8_xray["log"]["loglevel"], "info");
        assert_eq!(v8_xray["routing"]["domainStrategy"], "AsIs");
        assert_eq!(v8_xray["routing"]["domainMatcher"], "linear");
        assert_eq!(v8_xray["dns"]["queryStrategy"], "UseIPv4");
        assert_eq!(v8_xray["dns"]["disableCache"], true);
        assert_eq!(v8_xray["dns"]["tag"], "dns-in");
        assert_eq!(v8_xray["dns"]["servers"][0], "https://1.1.1.1/dns-query");
        assert_eq!(v8_xray["dns"]["hosts"]["example.internal"], "127.0.0.1");
    }

    #[test]
    fn reorder_sites_controls_compiled_nginx_server_block_order() {
        let (mut cfg, secrets) = sample_cfg_and_secrets();
        materialize_legacy_v1_into_edge(&mut cfg);
        let primary_id = seed_edge_site_uuid("primary");
        let companion_id = seed_edge_site_uuid("companion-openlist");
        let ip_default_id = seed_edge_site_uuid("ip-default");

        apply_edge_edits(
            &mut cfg,
            &[EdgeEdit::ReorderSites {
                order: vec![companion_id, primary_id, ip_default_id],
            }],
        )
        .unwrap();

        let val = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let files = render_files(&val, &[], "8").unwrap();
        let nginx = std::str::from_utf8(&files["nginx.conf"]).unwrap();

        let companion_pos = nginx
            .find("server_name files.example.com;")
            .expect("companion server block");
        let primary_pos = nginx
            .find("server_name speedtest.example.com;")
            .expect("primary server block");
        assert!(
            companion_pos < primary_pos,
            "reordered companion site must appear before primary site in compiled nginx.conf"
        );
        // Single quic reuseport per address family remains on IpDefault only.
        assert_eq!(nginx.matches("quic reuseport").count(), 2);
    }

    #[test]
    fn compiles_typed_location_controls_https_and_grpc_proxies_deterministically() {
        let (mut cfg, secrets) = sample_cfg_and_secrets();
        let baseline_val = ValidatedConfig::try_new(cfg.clone(), secrets.clone()).unwrap();
        let baseline_v8 = render_files(&baseline_val, &[], "8").unwrap();
        let baseline_v7 = render_files(&baseline_val, &[], "7").unwrap();

        // Materializing defaults with empty new fields preserves byte-identical v7/v8 parity.
        materialize_legacy_v1_into_edge(&mut cfg);
        let mat_val = ValidatedConfig::try_new(cfg.clone(), secrets.clone()).unwrap();
        assert_eq!(
            render_files(&mat_val, &[], "7").unwrap()["nginx.conf"],
            baseline_v7["nginx.conf"]
        );
        assert_eq!(
            render_files(&mat_val, &[], "8").unwrap()["nginx.conf"],
            baseline_v8["nginx.conf"]
        );

        let primary_id = seed_edge_site_uuid("primary");
        apply_edge_edits(
            &mut cfg,
            &[
                EdgeEdit::UpsertLocation {
                    site_id: primary_id,
                    location: EdgeLocation {
                        id: seed_edge_location_uuid("test-https-proxy"),
                        enabled: true,
                        match_kind: EdgeMatchKind::PrefixPriority,
                        path: "/secure-app/".into(),
                        backend: EdgeBackend::LoopbackProxy {
                            upstream_port: 18443,
                            protocol: LoopbackProxyProtocol::Https,
                            strip_prefix: true,
                            websocket: true,
                            streaming: false,
                            max_body_mib: Some(32),
                            read_timeout_secs: Some(90),
                            profile: LoopbackProxyProfile::Standard,
                        },
                        custom_headers: vec![EdgeResponseHeader {
                            name: "X-Frame-Options".into(),
                            value: "SAMEORIGIN".into(),
                        }],
                        ip_allow: vec!["10.0.0.0/8".into(), "192.168.1.10".into()],
                        ip_deny: vec!["all".into()],
                        gzip_override: Some(true),
                    },
                },
                EdgeEdit::UpsertLocation {
                    site_id: primary_id,
                    location: EdgeLocation {
                        id: seed_edge_location_uuid("test-grpc-proxy"),
                        enabled: true,
                        match_kind: EdgeMatchKind::PrefixPriority,
                        path: "/grpc.v1.Service/".into(),
                        backend: EdgeBackend::LoopbackProxy {
                            upstream_port: 19090,
                            protocol: LoopbackProxyProtocol::Grpc,
                            strip_prefix: false,
                            websocket: true, // Must be omitted on gRPC
                            streaming: false,
                            max_body_mib: Some(16),
                            read_timeout_secs: Some(120),
                            profile: LoopbackProxyProfile::Standard,
                        },
                        custom_headers: vec![],
                        ip_allow: vec![],
                        ip_deny: vec![],
                        gzip_override: Some(false),
                    },
                },
            ],
        )
        .unwrap();

        let val = ValidatedConfig::try_new(cfg, secrets).unwrap();
        let files = render_files(&val, &[], "8").unwrap();
        let nginx = std::str::from_utf8(&files["nginx.conf"]).unwrap();

        // HTTPS upstream + ordered allow/deny + gzip on + custom header
        let https_idx = nginx
            .find("location ^~ /secure-app/")
            .expect("https proxy location");
        let https_slice = &nginx[https_idx..https_idx + 900.min(nginx.len() - https_idx)];
        assert!(https_slice.contains("proxy_pass https://127.0.0.1:18443/;"));
        assert!(https_slice.contains("proxy_ssl_verify off;"));
        let allow1 = https_slice.find("allow 10.0.0.0/8;").unwrap();
        let allow2 = https_slice.find("allow 192.168.1.10;").unwrap();
        let deny_all = https_slice.find("deny all;").unwrap();
        assert!(allow1 < allow2 && allow2 < deny_all);
        assert!(https_slice.contains("gzip on;"));
        assert!(https_slice.contains("add_header X-Frame-Options \"SAMEORIGIN\" always;"));

        // gRPC upstream omits HTTP/1.1 websocket headers and emits grpc_pass + gzip off
        let grpc_idx = nginx
            .find("location ^~ /grpc.v1.Service/")
            .expect("grpc proxy location");
        let grpc_end = nginx[grpc_idx..].find("        }").unwrap() + grpc_idx;
        let grpc_block = &nginx[grpc_idx..grpc_end];
        assert!(grpc_block.contains("grpc_pass grpc://127.0.0.1:19090;"));
        assert!(grpc_block.contains("gzip off;"));
        assert!(!grpc_block.contains("proxy_http_version 1.1;"));
        assert!(!grpc_block.contains("Upgrade $http_upgrade"));
    }
}
