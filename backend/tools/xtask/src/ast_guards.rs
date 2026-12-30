use std::{collections::BTreeSet, fs, path::Path};
use syn::{
    Attribute, Block, Expr, ExprCall, ExprMethodCall, ImplItem, Item, ItemFn, Meta, Pat, Stmt,
    Token,
    punctuated::Punctuated,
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

const G9_EXCLUDED_FN_NAMES: &[&str] = &["new", "router", "openapi", "id", "descriptor"];

/// Pre-Wave-3 v0.23.0 domain inherent helpers retained strictly for zero-conflict parallel wave merging.
/// Any newly introduced unwired `pub fn` in `domains/*/src/` fails G9 immediately.
const LEGACY_PRE_WAVE3_UNWIRED_ALLOWLIST: &[(&str, &str)] = &[
    (
        "domains/nodectl-dom-catalogue/src/lib.rs",
        "derive_wireguard_keys",
    ),
    (
        "domains/nodectl-dom-deploy/src/lib.rs",
        "minimum_downgrade_version",
    ),
    ("domains/nodectl-dom-egress/src/lib.rs", "needs_ingress"),
    (
        "domains/nodectl-dom-web-services/src/lib.rs",
        "publish_bundle",
    ),
];

pub fn check_ast_invariants(crates_root: &Path, violations: &mut Vec<String>) {
    let mut files = Vec::new();
    collect_rs_files(crates_root, crates_root, &mut files);
    for (rel, content) in &files {
        check_source_ast(rel, content, violations);
    }
    check_unwired_domain_pub_fns(&files, violations);
}

fn collect_rs_files(base: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut sorted: Vec<_> = entries.flatten().collect();
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs_files(base, &path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if let Ok(content) = fs::read_to_string(&path) {
                out.push((rel, content));
            }
        }
    }
}

fn meta_requires_cfg_test(meta: &Meta) -> bool {
    match meta {
        Meta::Path(p) => p.is_ident("test"),
        Meta::List(list) => {
            if list.path.is_ident("not") {
                return false;
            }
            let Ok(nested) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            if list.path.is_ident("all") {
                nested.iter().any(meta_requires_cfg_test)
            } else if list.path.is_ident("any") {
                !nested.is_empty() && nested.iter().all(meta_requires_cfg_test)
            } else {
                false
            }
        }
        Meta::NameValue(_) => false,
    }
}

fn has_cfg_test_attr(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        let segs: Vec<String> = attr
            .path()
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if segs == ["test"] || (segs.len() == 2 && segs[1] == "test") {
            return true;
        }
        if attr.path().is_ident("cfg")
            && let Ok(inner) = attr.parse_args::<Meta>()
            && meta_requires_cfg_test(&inner)
        {
            return true;
        }
    }
    false
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn strip_cfg_test_block(block: &mut Block) {
    block.stmts.retain_mut(|stmt| match stmt {
        Stmt::Item(item) => {
            if has_cfg_test_attr(item_attrs(item)) {
                return false;
            }
            strip_cfg_test_in_item(item);
            true
        }
        Stmt::Local(local) => !has_cfg_test_attr(&local.attrs),
        Stmt::Macro(mac) => !has_cfg_test_attr(&mac.attrs),
        Stmt::Expr(_, _) => true,
    });
}

fn strip_cfg_test_in_item(item: &mut Item) {
    match item {
        Item::Mod(m) => {
            if let Some((_, sub_items)) = &mut m.content {
                strip_cfg_test_items(sub_items);
            }
        }
        Item::Impl(imp) => {
            imp.items.retain_mut(|ii| {
                if has_cfg_test_attr(impl_item_attrs(ii)) {
                    return false;
                }
                if let ImplItem::Fn(f) = ii {
                    strip_cfg_test_block(&mut f.block);
                }
                true
            });
        }
        Item::Fn(f) => strip_cfg_test_block(&mut f.block),
        _ => {}
    }
}

fn strip_cfg_test_items(items: &mut Vec<Item>) {
    items.retain_mut(|item| {
        if has_cfg_test_attr(item_attrs(item)) {
            return false;
        }
        strip_cfg_test_in_item(item);
        true
    });
}

fn parse_production_ast(content: &str) -> Option<syn::File> {
    let mut file = syn::parse_file(content).ok()?;
    strip_cfg_test_items(&mut file.items);
    Some(file)
}

fn line_starts_cfg_test_attr(trimmed: &str) -> bool {
    if !trimmed.starts_with("#[") {
        return false;
    }
    if trimmed.starts_with("#[test]")
        || trimmed.starts_with("#[tokio::test")
        || trimmed.starts_with("#[cfg(test)]")
    {
        return true;
    }
    if trimmed.starts_with("#[cfg(")
        && !trimmed.starts_with("#[cfg(not(")
        && let Ok(file) = syn::parse_str::<syn::File>(&format!("{trimmed}\nfn _probe() {{}}"))
    {
        return file
            .items
            .first()
            .is_some_and(|i| has_cfg_test_attr(item_attrs(i)));
    }
    false
}

fn scan_code_delimiters(line: &str) -> (i32, bool) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut brace_delta = 0i32;
    let mut saw_top_semi = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            brace_delta += 1;
        } else if b == b'}' {
            brace_delta -= 1;
        } else if b == b';' && brace_delta == 0 {
            saw_top_semi = true;
        }
        i += 1;
    }
    (brace_delta, saw_top_semi)
}

/// Mask lines belonging to `#[cfg(test)]` / `#[test]` items while preserving 1-based line numbers
/// for all production code before AND after inline test blocks.
fn mask_cfg_test_lines(content: &str) -> Vec<String> {
    let raw: Vec<&str> = content.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    let mut skipping = false;
    let mut saw_open_brace = false;
    let mut brace_depth = 0i32;
    let mut in_attr = false;

    for line in raw {
        let trimmed = line.trim();
        if !skipping && line_starts_cfg_test_attr(trimmed) {
            skipping = true;
            saw_open_brace = false;
            brace_depth = 0;
            in_attr = true;
        }

        if skipping {
            out.push(String::new());
            if in_attr {
                if trimmed.ends_with(']') {
                    in_attr = false;
                }
                continue;
            }
            if trimmed.starts_with("#[") {
                if !trimmed.ends_with(']') {
                    in_attr = true;
                }
                continue;
            }
            let (delta, saw_semi) = scan_code_delimiters(line);
            if line.contains('{') {
                saw_open_brace = true;
            }
            brace_depth += delta;
            if (saw_open_brace && brace_depth <= 0) || (!saw_open_brace && saw_semi) {
                skipping = false;
            }
        } else {
            out.push(line.to_owned());
        }
    }
    out
}

pub fn check_source_ast(rel: &str, content: &str, violations: &mut Vec<String>) {
    let Some(file) = parse_production_ast(content) else {
        return;
    };
    let masked_owned = mask_cfg_test_lines(content);
    let prod_lines: Vec<&str> = masked_owned.iter().map(String::as_str).collect();

    let crate_name = extract_crate_name(rel);
    let is_domain_or_http =
        rel.starts_with("domains/") || rel.starts_with("platform/nodectl-http/");
    let is_http_module = rel.ends_with("/http.rs") || rel.ends_with("/uds_server.rs");
    let is_render_or_tx = rel.starts_with("platform/nodectl-render/src/")
        || rel.starts_with("platform/nodectl-tx/src/");

    // G1 + G5: Real OpenAPI handlers (no detached doc_* stubs) + compile-time auth proof extractors.
    check_openapi_and_auth_items(rel, &file.items, violations);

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
        check_silent_discards(rel, &file, &prod_lines, violations);
    }

    // G4: Zero direct blocking I/O / subprocess calls inside `async fn` handlers.
    if is_http_module || rel.starts_with("platform/nodectl-http/src/platform.rs") {
        check_async_blocking_items(rel, &file.items, violations);
    }

    // G6: Zero raw `.to_string()` OS error leakage in HTTP JSON error payloads.
    if is_http_module {
        for (idx, line) in prod_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with("//") {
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
            .filter(|i| matches!(i, Item::Struct(_)))
            .count();
        if struct_count > 75 {
            violations.push(format!(
                "G7 anti-pileup: `crates/{rel}` has {struct_count} structs (budget <= 75); keep new domain HTTP DTOs inside each owning domain's `src/dto.rs`"
            ));
        }
    }

    // G8: Forbid silent `.unwrap_or_else(...)` fallbacks on fallible render/config/recovery calls
    // in `platform/nodectl-render/src/` and `platform/nodectl-tx/src/`.
    if is_render_or_tx {
        check_silent_render_fallbacks(rel, &file, &prod_lines, violations);
    }
}

fn check_openapi_and_auth_items(rel: &str, items: &[Item], violations: &mut Vec<String>) {
    for item in items {
        match item {
            Item::Fn(func) => check_openapi_and_auth_fn(rel, func, violations),
            Item::Mod(m) => {
                if let Some((_, sub_items)) = &m.content {
                    check_openapi_and_auth_items(rel, sub_items, violations);
                }
            }
            _ => {}
        }
    }
}

fn check_async_blocking_items(rel: &str, items: &[Item], violations: &mut Vec<String>) {
    for item in items {
        match item {
            Item::Fn(func) if func.sig.asyncness.is_some() => {
                let mut blocker = AsyncBlockingVisitor {
                    rel,
                    fn_name: func.sig.ident.to_string(),
                    violations,
                };
                blocker.visit_block(&func.block);
            }
            Item::Mod(m) => {
                if let Some((_, sub_items)) = &m.content {
                    check_async_blocking_items(rel, sub_items, violations);
                }
            }
            _ => {}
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

fn is_serde_json_to_string(expr: &Expr) -> bool {
    if let Expr::Call(call) = expr
        && let Expr::Path(ep) = call.func.as_ref()
    {
        let segs: Vec<String> = ep
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        return segs == ["serde_json", "to_string"];
    }
    false
}

fn expr_mentions_legacy_transports_tpl(expr: &Expr) -> bool {
    struct TplFinder(bool);
    impl<'ast> Visit<'ast> for TplFinder {
        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            if mac.tokens.to_string().contains("nginx-transports.conf.tpl") {
                self.0 = true;
            }
        }
    }
    let mut finder = TplFinder(false);
    finder.visit_expr(expr);
    finder.0
}

fn is_valid_allow_fallback_comment(line: &str) -> bool {
    let Some((_, comment)) = line.split_once("//") else {
        return false;
    };
    let Some(reason) = comment.trim().strip_prefix("allow-fallback:") else {
        return false;
    };
    let cleaned = reason.trim();
    let lower = cleaned.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "" | "ignore" | "ignored" | "ok" | "todo" | "noop" | "no-op"
    ) {
        return false;
    }
    cleaned.chars().count() >= 12
}

fn statement_window_has_allow_fallback(lines: &[&str], idx: usize) -> bool {
    let mut stmt_start = idx;
    let min_start = idx.saturating_sub(25);
    while stmt_start > min_start {
        let prev = lines[stmt_start - 1].trim();
        if prev.ends_with(';') || prev.ends_with('{') || prev.ends_with('}') {
            break;
        }
        stmt_start -= 1;
    }
    let check_start = stmt_start.saturating_sub(1);
    let check_end = (idx + 1).min(lines.len().saturating_sub(1));
    lines[check_start..=check_end]
        .iter()
        .any(|l| is_valid_allow_fallback_comment(l))
}

fn check_silent_render_fallbacks(
    rel: &str,
    file: &syn::File,
    lines: &[&str],
    violations: &mut Vec<String>,
) {
    struct FallbackVisitor<'a> {
        rel: &'a str,
        legacy_exempted: bool,
        targets: Vec<String>,
    }
    impl<'ast> Visit<'ast> for FallbackVisitor<'_> {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if node.method == "unwrap_or_else"
                && let Some(Expr::Closure(closure)) = node.args.first()
                && closure.inputs.len() == 1
                && !is_serde_json_to_string(&node.receiver)
            {
                // Pre-Wave-2 compatibility: engine.rs currently has a single legacy fallback on
                // `nginx-transports.conf.tpl` scheduled for removal in Wave 2. Exempt at most
                // that one site so arch-check passes cleanly both before and after Wave 2 merges.
                if self.rel == "platform/nodectl-render/src/engine.rs"
                    && !self.legacy_exempted
                    && expr_mentions_legacy_transports_tpl(&node.receiver)
                {
                    self.legacy_exempted = true;
                } else {
                    let target =
                        call_target_name(&node.receiver).unwrap_or_else(|| "Result".into());
                    self.targets.push(target);
                }
            }
            visit::visit_expr_method_call(self, node);
        }
    }

    let mut visitor = FallbackVisitor {
        rel,
        legacy_exempted: false,
        targets: Vec::new(),
    };
    visitor.visit_file(file);
    if visitor.targets.is_empty() {
        return;
    }

    let mut line_legacy_exempted = false;
    let mut accounted = 0usize;
    let mut target_idx = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || !trimmed.contains("unwrap_or_else") {
            continue;
        }
        let lookahead_end = (idx + 3).min(lines.len());
        let forward = lines[idx..lookahead_end].join(" ");
        // Distinguish 1-arg `Result::unwrap_or_else(|err|` from 0-arg `Option::unwrap_or_else(||`.
        let Some((_, after)) = forward.split_once("unwrap_or_else(") else {
            continue;
        };
        let after_trim = after.trim_start();
        if !after_trim.starts_with('|') || after_trim.starts_with("||") {
            continue;
        }

        let back_start = idx.saturating_sub(25);
        let stmt_context = lines[back_start..=idx].join(" ");
        if stmt_context.contains("serde_json::to_string(") {
            continue;
        }
        if rel == "platform/nodectl-render/src/engine.rs"
            && !line_legacy_exempted
            && stmt_context.contains("nginx-transports.conf.tpl")
        {
            line_legacy_exempted = true;
            continue;
        }

        accounted += 1;
        let call_name = visitor
            .targets
            .get(target_idx)
            .map(String::as_str)
            .unwrap_or("Result");
        target_idx += 1;

        if !statement_window_has_allow_fallback(lines, idx) {
            violations.push(format!(
                "G8 silent-render-fallback: `crates/{rel}:{}` uses silent `.unwrap_or_else(...)` fallback on `{call_name}` without an adjacent `// allow-fallback: <reason >= 12 chars>` comment",
                idx + 1
            ));
        }
    }

    // Safety net: ensure split-line formatting tricks can never evade AST detection.
    while accounted < visitor.targets.len() {
        let call_name = &visitor.targets[accounted];
        violations.push(format!(
            "G8 silent-render-fallback: `crates/{rel}` uses silent `.unwrap_or_else(...)` fallback on `{call_name}` without an adjacent `// allow-fallback: <reason >= 12 chars>` comment"
        ));
        accounted += 1;
    }
}

#[derive(Debug)]
struct DomainPubFnDecl {
    rel: String,
    name: String,
    line: usize,
}

fn collect_macro_idents(token_text: &str, out: &mut BTreeSet<String>) {
    let bytes = token_text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.insert(token_text[start..i].to_owned());
            continue;
        }
        i += 1;
    }
}

fn collect_production_callers(file: &syn::File, callers: &mut BTreeSet<String>) {
    struct CallerVisitor<'a> {
        callers: &'a mut BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for CallerVisitor<'_> {
        fn visit_attribute(&mut self, _node: &'ast Attribute) {
            // Do not treat attributes (such as `#[utoipa::path]` or `#[derive]`) as runtime callers.
        }

        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            self.callers.insert(node.method.to_string());
            visit::visit_expr_method_call(self, node);
        }

        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if let Some(last) = node.path.segments.last() {
                self.callers.insert(last.ident.to_string());
            }
            visit::visit_expr_path(self, node);
        }

        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            collect_macro_idents(&node.tokens.to_string(), self.callers);
            visit::visit_macro(self, node);
        }
    }

    let mut visitor = CallerVisitor { callers };
    visitor.visit_file(file);
}

fn find_fn_line_and_allow_unwired(lines: &[&str], fn_name: &str) -> (usize, bool) {
    let needle = format!("fn {fn_name}");
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || !trimmed.contains(&needle) {
            continue;
        }
        let after = trimmed
            .split_once(&needle)
            .map(|(_, rest)| rest)
            .unwrap_or("");
        if after.starts_with('(') || after.starts_with('<') || after.starts_with(' ') {
            let start = idx.saturating_sub(2);
            let allowed = lines[start..=idx].iter().any(|l| {
                l.split_once("//")
                    .and_then(|(_, c)| c.trim().strip_prefix("allow-unwired:"))
                    .is_some_and(|r| r.trim().chars().count() >= 12)
            });
            return (idx + 1, allowed);
        }
    }
    (1, false)
}

fn collect_domain_pub_fns_in_items(
    rel: &str,
    items: &[Item],
    lines: &[&str],
    decls: &mut Vec<DomainPubFnDecl>,
) {
    for item in items {
        match item {
            Item::Fn(func) if matches!(func.vis, syn::Visibility::Public(_)) => {
                let name = func.sig.ident.to_string();
                if G9_EXCLUDED_FN_NAMES.contains(&name.as_str()) {
                    continue;
                }
                let (line, allowed) = find_fn_line_and_allow_unwired(lines, &name);
                if !allowed {
                    decls.push(DomainPubFnDecl {
                        rel: rel.to_owned(),
                        name,
                        line,
                    });
                }
            }
            // Only inherent `impl` blocks (`trait_` is None); trait impls are excluded by G9.
            Item::Impl(imp) if imp.trait_.is_none() => {
                for ii in &imp.items {
                    if let ImplItem::Fn(method) = ii
                        && matches!(method.vis, syn::Visibility::Public(_))
                    {
                        let name = method.sig.ident.to_string();
                        if G9_EXCLUDED_FN_NAMES.contains(&name.as_str()) {
                            continue;
                        }
                        let (line, allowed) = find_fn_line_and_allow_unwired(lines, &name);
                        if !allowed {
                            decls.push(DomainPubFnDecl {
                                rel: rel.to_owned(),
                                name,
                                line,
                            });
                        }
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, sub_items)) = &m.content {
                    collect_domain_pub_fns_in_items(rel, sub_items, lines, decls);
                }
            }
            _ => {}
        }
    }
}

pub fn check_unwired_domain_pub_fns(files: &[(String, String)], violations: &mut Vec<String>) {
    let mut callers = BTreeSet::new();
    let mut decls = Vec::new();

    for (rel, content) in files {
        // Integration test suites under `<crate>/tests/` do not count as production wiring.
        if rel.contains("/tests/") || rel.starts_with("tests/") {
            continue;
        }
        let Some(ast) = parse_production_ast(content) else {
            continue;
        };
        collect_production_callers(&ast, &mut callers);

        if rel.starts_with("domains/") && rel.contains("/src/") && !rel.ends_with("/mod.rs") {
            let masked = mask_cfg_test_lines(content);
            let lines: Vec<&str> = masked.iter().map(String::as_str).collect();
            collect_domain_pub_fns_in_items(rel, &ast.items, &lines, &mut decls);
        }
    }

    for decl in decls {
        if LEGACY_PRE_WAVE3_UNWIRED_ALLOWLIST
            .iter()
            .any(|&(allow_rel, allow_fn)| allow_rel == decl.rel && allow_fn == decl.name)
        {
            continue;
        }
        if !callers.contains(&decl.name) {
            violations.push(format!(
                "G9 unwired-domain-pub-fn: `crates/{}:{}` exports `pub fn {}` with zero production callers across `backend/crates/`; wire it into Assembly/SPI/HTTP or demote visibility",
                decl.rel, decl.line, decl.name
            ));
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

    #[test]
    fn negative_control_cfg_test_ast_filter_checks_production_code_after_inline_tests() {
        let mut v = Vec::new();
        check_source_ast(
            "domains/nodectl-dom-fleet/src/http.rs",
            r#"
            #[cfg(test)]
            mod early_inline_tests {
                #[utoipa::path(get, path = "/test_only")]
                async fn doc_test_stub() {}

                fn test_only_leak(e: std::io::Error) {
                    let _ = serde_json::json!({ "error": e.to_string() });
                }
            }

            #[utoipa::path(get, path = "/prod_after_test")]
            async fn handle_prod_after_test() {
                let _ = std::fs::read_to_string("/etc/hosts");
                let err = std::io::Error::other("boom");
                let _ = serde_json::json!({ "error": err.to_string() });
            }
            "#,
            &mut v,
        );
        assert!(
            !v.iter().any(|m| m.contains("doc_test_stub")),
            "inline #[cfg(test)] stub must be ignored: {v:?}"
        );
        assert!(
            v.iter()
                .any(|m| m.contains("G5 missing-auth-extractor")
                    && m.contains("handle_prod_after_test")),
            "production handler after #[cfg(test)] must be audited: {v:?}"
        );
        assert!(
            v.iter()
                .any(|m| m.contains("G4 blocking-in-async") && m.contains("handle_prod_after_test")),
            "blocking call in production code after #[cfg(test)] must be caught: {v:?}"
        );
        assert!(
            v.iter().any(|m| m.contains("G6 raw-error-leak")),
            "G6 leak in production code after #[cfg(test)] must be caught: {v:?}"
        );
    }

    #[test]
    fn negative_control_g8_rejects_silent_render_or_tx_fallback_and_accepts_rationale() {
        let mut bad = Vec::new();
        check_source_ast(
            "platform/nodectl-render/src/engine.rs",
            r#"
            pub fn broken_render(tpl: &str, vars: &Vars) -> String {
                render_template(tpl, vars).unwrap_or_else(|_| String::new())
            }
            "#,
            &mut bad,
        );
        assert!(
            bad.iter()
                .any(|m| m.contains("G8 silent-render-fallback") && m.contains("render_template")),
            "expected G8 violation in nodectl-render, got {bad:?}"
        );

        let mut bad_tx = Vec::new();
        check_source_ast(
            "platform/nodectl-tx/src/transaction.rs",
            r#"
            pub fn broken_tx(store: &Store) -> Report {
                // allow-fallback: too short
                recover_interrupted(store, None, None).unwrap_or_else(|_| Report::default())
            }
            "#,
            &mut bad_tx,
        );
        assert!(
            bad_tx
                .iter()
                .any(|m| m.contains("G8 silent-render-fallback")),
            "short allow-fallback comment must still fail G8: {bad_tx:?}"
        );

        let mut good = Vec::new();
        check_source_ast(
            "platform/nodectl-render/src/engine.rs",
            r#"
            pub fn ok_render(opt: Option<String>, tpl: &str, vars: &Vars) -> String {
                let prefix = opt.unwrap_or_else(|| "default".into());
                // allow-fallback: historical v1 snapshot omits optional footer block
                let body = render_template(tpl, vars).unwrap_or_else(|_| String::new());
                format!("{prefix}{body}")
            }
            "#,
            &mut good,
        );
        assert!(
            good.is_empty(),
            "0-arg Option::unwrap_or_else and documented allow-fallback must pass: {good:?}"
        );
    }

    #[test]
    fn negative_control_g9_rejects_unwired_domain_pub_fn_and_allows_wired_or_trait_fns() {
        let files = vec![
            (
                "domains/nodectl-dom-demo/src/lib.rs".to_owned(),
                r#"
                pub struct DemoDomain;

                impl DemoDomain {
                    pub const fn new() -> Self { Self }
                    pub fn descriptor(&self) -> &'static str { "dom.demo" }
                    pub fn wired_action(&self) -> usize { 42 }
                    pub fn forgotten_orphan_helper(&self) -> usize { 0 }
                    pub(crate) fn internal_helper(&self) -> usize { 1 }
                }

                impl RenderContributor for DemoDomain {
                    fn id(&self) -> &'static str { "dom.demo" }
                    fn contribute_files(&self) {}
                }

                pub fn free_unwired_api() -> bool { true }

                #[cfg(test)]
                mod tests {
                    use super::*;
                    #[test]
                    fn unit_test_calling_orphan_does_not_count_as_prod_wiring() {
                        let d = DemoDomain::new();
                        let _ = d.forgotten_orphan_helper();
                        let _ = free_unwired_api();
                    }
                }
                "#
                .to_owned(),
            ),
            (
                "app/nodectl-assemble/src/lib.rs".to_owned(),
                r#"
                pub fn wire() {
                    let dom = DemoDomain::new();
                    let _ = dom.wired_action();
                }
                "#
                .to_owned(),
            ),
        ];

        let mut v = Vec::new();
        check_unwired_domain_pub_fns(&files, &mut v);
        assert!(
            v.iter()
                .any(|m| m.contains("G9 unwired-domain-pub-fn")
                    && m.contains("forgotten_orphan_helper")),
            "expected G9 on unwired inherent pub fn, got {v:?}"
        );
        assert!(
            v.iter()
                .any(|m| m.contains("G9 unwired-domain-pub-fn") && m.contains("free_unwired_api")),
            "expected G9 on unwired free pub fn, got {v:?}"
        );
        assert!(
            !v.iter().any(|m| m.contains("wired_action")
                || m.contains("internal_helper")
                || m.contains("contribute_files")
                || m.contains("new")
                || m.contains("descriptor")),
            "wired, pub(crate), trait impl, and excluded lifecycle methods must not trigger G9: {v:?}"
        );
    }
}
