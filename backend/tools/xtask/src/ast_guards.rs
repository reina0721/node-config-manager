use std::{fs, path::Path};
use syn::{
    Expr, ExprCall, ExprMethodCall, ItemFn, Pat, Stmt,
    visit::{self, Visit},
};

const GUARDED_DISCARD_METHODS: &[&str] = &[
    "write",
    "atomic_write",
    "remove_file",
    "remove_dir_all",
    "rename",
    "save",
    "save_inputs",
    "persist",
    "restart",
    "reload",
    "stop",
    "start",
    "daemon_reload",
    "write_systemd_unit",
    "rollback",
    "commit",
    "lock",
    "append",
    "update_step",
    "finish",
];

const PUBLIC_OR_CUSTOM_AUTH_HANDLERS: &[&str] = &[
    "handle_login",
    "handle_logout",
    "handle_setup_claim",
    "handle_setup_status",
    "handle_setup_initialize",
];

const AUTH_EXTRACTOR_TYPES: &[&str] = &["AuthedRead", "AuthedWrite", "StepUpWrite", "PeerAuthed"];

/// State paths strictly owned by a single autonomous domain crate.
const SINGLE_OWNER_STATE_PATHS: &[(&str, &str)] = &[
    ("admin/fleet.json", "nodectl-dom-fleet"),
    ("proxy-access/access.json", "nodectl-dom-proxy-access"),
    ("distribution/access.json", "nodectl-dom-share"),
];

pub fn check_ast_invariants(crates_root: &Path, violations: &mut Vec<String>) {
    walk_rs(crates_root, crates_root, violations);
}

fn walk_rs(base: &Path, dir: &Path, violations: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            walk_rs(base, &path, violations);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if let Ok(content) = fs::read_to_string(&path) {
                check_source_ast(&rel, &content, violations);
            }
        }
    }
}

pub fn check_source_ast(rel: &str, content: &str, violations: &mut Vec<String>) {
    let prod_part = content.split("#[cfg(test)]").next().unwrap_or(content);
    let Ok(file) = syn::parse_file(prod_part) else {
        return;
    };

    let crate_name = extract_crate_name(rel);
    let is_domain_or_http =
        rel.starts_with("domains/") || rel.starts_with("platform/nodectl-http/");
    let is_http_module = rel.ends_with("/http.rs") || rel.ends_with("/uds_server.rs");

    // G1 + G5: Real OpenAPI handlers (no detached doc_* stubs) + compile-time auth proof extractors.
    for item in &file.items {
        if let syn::Item::Fn(func) = item {
            check_openapi_and_auth_fn(rel, func, violations);
        }
    }

    // G2: Single-writer state path ownership across domains.
    if rel.starts_with("domains/") {
        let mut owner_visitor = StateOwnershipVisitor {
            rel,
            crate_name: crate_name.as_deref().unwrap_or(""),
            violations,
        };
        owner_visitor.visit_file(&file);
    }

    // G3: Zero undocumented silent error discards (`let _ = <fallible_call>;`).
    if is_domain_or_http {
        let lines: Vec<&str> = prod_part.lines().collect();
        check_silent_discards(rel, &file, &lines, violations);
    }

    // G4: Zero direct blocking I/O / subprocess calls inside `async fn` handlers.
    if is_http_module || rel.starts_with("platform/nodectl-http/src/platform.rs") {
        for item in &file.items {
            if let syn::Item::Fn(func) = item
                && func.sig.asyncness.is_some()
            {
                let mut blocker = AsyncBlockingVisitor {
                    rel,
                    fn_name: func.sig.ident.to_string(),
                    violations,
                };
                blocker.visit_block(&func.block);
            }
        }
    }

    // G6: Zero raw `.to_string()` OS error leakage in HTTP JSON error payloads.
    if is_http_module {
        for (idx, line) in prod_part.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("\"error\":") && trimmed.contains(".to_string()") {
                violations.push(format!(
                    "G6 raw-error-leak: `crates/{rel}:{}` serializes raw `.to_string()` error into JSON response; emit structured ErrorCode instead",
                    idx + 1
                ));
            }
        }
    }

    // G7: Prevent contracts/src/api_dto.rs from growing into a new domain DTO dump.
    if rel == "kernel/nodectl-contracts/src/api_dto.rs" {
        let struct_count = file
            .items
            .iter()
            .filter(|i| matches!(i, syn::Item::Struct(_)))
            .count();
        if struct_count > 75 {
            violations.push(format!(
                "G7 anti-pileup: `crates/{rel}` has {struct_count} structs (budget <= 75); keep new domain HTTP DTOs inside each owning domain's `src/dto.rs`"
            ));
        }
    }
}

fn extract_crate_name(rel: &str) -> Option<String> {
    let mut parts = rel.split('/');
    let _quadrant = parts.next()?;
    let crate_dir = parts.next()?;
    Some(crate_dir.to_owned())
}

fn has_utoipa_path_attr(func: &ItemFn) -> bool {
    func.attrs.iter().any(|attr| {
        let segments: Vec<String> = attr
            .path()
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        segments == ["utoipa", "path"] || segments == ["path"]
    })
}

fn fn_has_auth_extractor(func: &ItemFn) -> bool {
    for input in &func.sig.inputs {
        if let syn::FnArg::Typed(pat_type) = input
            && let syn::Type::Path(tp) = pat_type.ty.as_ref()
            && let Some(last) = tp.path.segments.last()
            && AUTH_EXTRACTOR_TYPES.contains(&last.ident.to_string().as_str())
        {
            return true;
        }
    }
    false
}

fn check_openapi_and_auth_fn(rel: &str, func: &ItemFn, violations: &mut Vec<String>) {
    if !has_utoipa_path_attr(func) {
        return;
    }
    let name = func.sig.ident.to_string();
    if name.starts_with("doc_") || func.block.stmts.is_empty() {
        violations.push(format!(
            "G1 detached-openapi-stub: `crates/{rel}` defines stub `{name}`; attach `#[utoipa::path]` directly to the real Axum handler"
        ));
        return;
    }
    if !PUBLIC_OR_CUSTOM_AUTH_HANDLERS.contains(&name.as_str()) && !fn_has_auth_extractor(func) {
        violations.push(format!(
            "G5 missing-auth-extractor: `crates/{rel}` handler `{name}` lacks a compile-time auth proof extractor (AuthedRead / AuthedWrite / StepUpWrite / PeerAuthed)"
        ));
    }
}

struct StateOwnershipVisitor<'a> {
    rel: &'a str,
    crate_name: &'a str,
    violations: &'a mut Vec<String>,
}

impl<'ast> Visit<'ast> for StateOwnershipVisitor<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == "join"
            && let Some(Expr::Lit(expr_lit)) = node.args.first()
            && let syn::Lit::Str(lit_str) = &expr_lit.lit
        {
            let val = lit_str.value();
            for &(owned_path, owner_crate) in SINGLE_OWNER_STATE_PATHS {
                if val == owned_path && self.crate_name != owner_crate {
                    self.violations.push(format!(
                        "G2 state-ownership: `crates/{}` accesses `{owned_path}` owned exclusively by `{owner_crate}`; collaborate via a narrow contract port instead",
                        self.rel
                    ));
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn is_valid_discard_rationale(comment: &str) -> bool {
    let cleaned = comment
        .trim()
        .trim_start_matches("//")
        .trim_start_matches("/*")
        .trim_end_matches("*/")
        .trim();
    let lower = cleaned.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "" | "ignore" | "ignored" | "ok" | "noop" | "no-op" | "best effort" | "best-effort"
    ) {
        return false;
    }
    cleaned.chars().count() >= 12
}

fn line_has_rationale(lines: &[&str], line_idx: usize) -> bool {
    let start = line_idx.saturating_sub(1);
    let end = (line_idx + 1).min(lines.len().saturating_sub(1));
    for line in &lines[start..=end] {
        if let Some((_, comment)) = line.split_once("//")
            && is_valid_discard_rationale(comment)
        {
            return true;
        }
    }
    false
}

fn call_target_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::MethodCall(mc) => Some(mc.method.to_string()),
        Expr::Call(call) => {
            if let Expr::Path(ep) = call.func.as_ref() {
                ep.path.segments.last().map(|s| s.ident.to_string())
            } else {
                None
            }
        }
        Expr::Await(aw) => call_target_name(&aw.base),
        Expr::Paren(p) => call_target_name(&p.expr),
        _ => None,
    }
}

fn check_silent_discards(
    rel: &str,
    file: &syn::File,
    lines: &[&str],
    violations: &mut Vec<String>,
) {
    // Collect guarded discard targets from AST first, then locate each `let _ =` occurrence in lines.
    struct DiscardCollector {
        targets: Vec<String>,
    }
    impl<'ast> Visit<'ast> for DiscardCollector {
        fn visit_stmt(&mut self, stmt: &'ast Stmt) {
            if let Stmt::Local(local) = stmt
                && matches!(local.pat, Pat::Wild(_))
                && let Some(init) = &local.init
                && let Some(name) = call_target_name(&init.expr)
                && GUARDED_DISCARD_METHODS.contains(&name.as_str())
            {
                self.targets.push(name);
            }
            visit::visit_stmt(self, stmt);
        }
    }

    let mut collector = DiscardCollector {
        targets: Vec::new(),
    };
    collector.visit_file(file);
    if collector.targets.is_empty() {
        return;
    }

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || !trimmed.starts_with("let _ =") {
            continue;
        }
        let window_end = (idx + 3).min(lines.len());
        let snippet = lines[idx..window_end].join(" ");
        for method in GUARDED_DISCARD_METHODS {
            let dot_call = format!(".{method}(");
            let path_call = format!("::{method}(");
            let bare_call = format!("let _ = {method}(");
            if (snippet.contains(&dot_call)
                || snippet.contains(&path_call)
                || snippet.contains(&bare_call))
                && !line_has_rationale(lines, idx)
            {
                violations.push(format!(
                    "G3 silent-error-discard: `crates/{rel}:{}` discards fallible `{method}(...)` via `let _ =` without an explicit rationale comment",
                    idx + 1
                ));
                break;
            }
        }
    }
}

struct AsyncBlockingVisitor<'a> {
    rel: &'a str,
    fn_name: String,
    violations: &'a mut Vec<String>,
}

impl<'ast> Visit<'ast> for AsyncBlockingVisitor<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        // Stop descending when entering an explicit blocking offload closure!
        let m = node.method.to_string();
        if m == "spawn_background" || (m == "run" && is_blocking_pool_receiver(&node.receiver)) {
            return;
        }
        if m == "connect_timeout" {
            self.violations.push(format!(
                "G4 blocking-in-async: `crates/{}` async fn `{}` calls blocking `connect_timeout`; use async tokio::net or BlockingPool",
                self.rel, self.fn_name
            ));
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = node.func.as_ref() {
            let path_str = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if path_str.ends_with("spawn_blocking") {
                return;
            }
            if path_str.starts_with("std::fs::")
                || path_str.starts_with("std::thread::sleep")
                || path_str.starts_with("std::net::TcpStream")
            {
                self.violations.push(format!(
                    "G4 blocking-in-async: `crates/{}` async fn `{}` directly calls blocking `{path_str}`; offload via `http.blocking.run(...)`",
                    self.rel, self.fn_name
                ));
            }
        }
        visit::visit_expr_call(self, node);
    }
}

fn is_blocking_pool_receiver(expr: &Expr) -> bool {
    match expr {
        Expr::Field(ef) => match &ef.member {
            syn::Member::Named(ident) => ident == "blocking",
            _ => false,
        },
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "blocking"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_control_g1_rejects_detached_openapi_stub() {
        let mut v = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-admin/src/http.rs",
            r#"
            #[utoipa::path(get, path = "/fake")]
            async fn doc_fake() {}
            "#,
            &mut v,
        );
        assert!(
            v.iter().any(|m| m.contains("G1 detached-openapi-stub")),
            "{v:?}"
        );
    }

    #[test]
    fn negative_control_g2_rejects_cross_domain_state_file_access() {
        let mut v = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-admin/src/http.rs",
            r#"
            fn steal(store: &Store) {
                let _p = store.state_dir.join("admin/fleet.json");
            }
            "#,
            &mut v,
        );
        assert!(v.iter().any(|m| m.contains("G2 state-ownership")), "{v:?}");
    }

    #[test]
    fn negative_control_g3_rejects_undocumented_discard_and_accepts_specific_rationale() {
        let mut bad = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-deploy/src/http.rs",
            r#"
            fn bad_fn(sd: &Sd) {
                let _ = sd.restart("xray"); // ignore
            }
            "#,
            &mut bad,
        );
        assert!(
            bad.iter().any(|m| m.contains("G3 silent-error-discard")),
            "{bad:?}"
        );

        let mut good = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-deploy/src/http.rs",
            r#"
            fn good_fn(audit: &Audit) {
                // best-effort: transaction already committed atomically before telemetry append.
                let _ = audit.append("admin", "apply", true, None);
            }
            "#,
            &mut good,
        );
        assert!(good.is_empty(), "expected clean pass, got {good:?}");
    }

    #[test]
    fn negative_control_g4_rejects_blocking_io_in_async_and_allows_blocking_pool() {
        let mut bad = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-deploy/src/http.rs",
            r#"
            async fn handle_bad() {
                let _ = std::fs::read_to_string("/etc/hosts");
            }
            "#,
            &mut bad,
        );
        assert!(
            bad.iter().any(|m| m.contains("G4 blocking-in-async")),
            "{bad:?}"
        );

        let mut good = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-deploy/src/http.rs",
            r#"
            async fn handle_good(state: &S) {
                let _ = state.http.blocking.run(|| {
                    std::fs::read_to_string("/etc/hosts")
                }).await;
            }
            "#,
            &mut good,
        );
        assert!(good.is_empty(), "expected clean pass, got {good:?}");
    }

    #[test]
    fn negative_control_g5_rejects_unprotected_api_handler_and_accepts_extractor() {
        let mut bad = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-fleet/src/http.rs",
            r#"
            #[utoipa::path(get, path = "/fleet")]
            async fn handle_fleet_get(State(s): State<S>) {
                let _x = 1;
            }
            "#,
            &mut bad,
        );
        assert!(
            bad.iter().any(|m| m.contains("G5 missing-auth-extractor")),
            "{bad:?}"
        );

        let mut good = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-fleet/src/http.rs",
            r#"
            #[utoipa::path(get, path = "/fleet")]
            async fn handle_fleet_get(_auth: AuthedRead, State(s): State<S>) {
                let _x = 1;
            }
            "#,
            &mut good,
        );
        assert!(good.is_empty(), "expected clean pass, got {good:?}");
    }

    #[test]
    fn negative_control_g6_rejects_raw_error_leak() {
        let mut bad = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-egress/src/http.rs",
            r#"
            fn leak(e: std::io::Error) {
                let _ = serde_json::json!({ "error": e.to_string() });
            }
            "#,
            &mut bad,
        );
        assert!(
            bad.iter().any(|m| m.contains("G6 raw-error-leak")),
            "{bad:?}"
        );
    }
}
