//! Bare-metal host provisioning for companion camouflage websites (Network Lab, LibreSpeed, OpenList).
//!
//! Keeps all privileged filesystem ownership, binary verification, loopback OpenList setup,
//! and `/var/www/nodectl-services` asset/download publishing isolated in Q1 `nodectl-sys-host`.

use crate::{artifacts, static_pub};
use nodectl_contracts::{
    Config,
    ports::{CommandSpec, ProcessRunner},
};
use nodectl_kernel::{
    DomainError, ErrorCode,
    fs_atomic::{atomic_write, check_private, private_dir},
};
use rand::RngCore;
use serde_json::{Value, json};
#[cfg(unix)]
use std::io::Write;
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub const PUBLIC_ROOT: &str = "/var/www/nodectl-services";
pub const INITIAL_PASSWORD: &str = "/etc/nodectl-services/openlist-initial.env";
pub const LIBRESPEED_CONFIG: &str = "/etc/nodectl-services/librespeed.toml";
pub const STORAGE_MARKER: &str = "/etc/nodectl-services/openlist-storage.json";

fn ensure_system_user(runner: &dyn ProcessRunner, user: &str) -> Result<(), DomainError> {
    if runner
        .run(&CommandSpec::new("id", [user]).with_allow_non_zero(true))
        .map(|o| o.exit_code != 0)
        .unwrap_or(true)
    {
        runner.run(&CommandSpec::new(
            "useradd",
            [
                "--system",
                "--user-group",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                user,
            ],
        ))?;
    }
    Ok(())
}

fn ensure_public_dir(path: &Path) -> Result<(), DomainError> {
    fs::create_dir_all(path)
        .map_err(|e| DomainError::io(format!("create public dir {}", path.display()), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|e| DomainError::io(format!("chmod public dir {}", path.display()), e))?;
    }
    Ok(())
}

fn prepare_download_file(root: &Path, size_mib: u32) -> Result<(), DomainError> {
    let length = u64::from(size_mib) * 1024 * 1024;
    let downloads_dir = root.join("downloads");
    ensure_public_dir(&downloads_dir)?;
    let destination = downloads_dir.join("test.bin");
    if let Ok(meta) = fs::symlink_metadata(&destination) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                "refusing to replace symlink or non-file test.bin",
            ));
        }
        if meta.len() == length {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&destination, fs::Permissions::from_mode(0o644))
                    .map_err(|e| DomainError::io("chmod existing test.bin", e))?;
            }
            return Ok(());
        }
    }

    #[cfg(unix)]
    {
        let c_path = std::ffi::CString::new(root.as_os_str().as_encoded_bytes())
            .map_err(|_| DomainError::validation("invalid download root path"))?;
        let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(c_path.as_ptr(), space.as_mut_ptr()) } != 0 {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "cannot verify free disk space for test download",
            ));
        }
        let space = unsafe { space.assume_init() };
        let available = u128::from(space.f_bavail) * u128::from(space.f_frsize);
        if available <= u128::from(length) + 64 * 1024 * 1024 {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "insufficient free disk space for configured speedtest download file",
            ));
        }
    }

    let tmp = tempfile::NamedTempFile::new_in(&downloads_dir)
        .map_err(|e| DomainError::io("stage test.bin", e))?;
    tmp.as_file()
        .set_len(length)
        .map_err(|e| DomainError::io("allocate test.bin", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))
            .map_err(|e| DomainError::io("chmod test.bin", e))?;
    }
    tmp.as_file()
        .sync_all()
        .map_err(|e| DomainError::io("sync test.bin", e))?;
    tmp.persist(&destination)
        .map_err(|e| DomainError::io("persist test.bin", e.error))?;
    Ok(())
}

pub fn provision_web_services(
    runner: &dyn ProcessRunner,
    config: &Config,
    release_dir: &Path,
    release_id: &str,
) -> Result<(), DomainError> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    let Some(web) = config.web_services.as_ref().filter(|w| w.enabled) else {
        return Ok(());
    };

    // 1. Install locked upstream native binaries (SHA-256 verified against the kernel version lock).
    for (component, binary) in [
        ("librespeed", "/usr/local/bin/speedtest-backend"),
        ("openlist", "/usr/local/bin/openlist"),
    ] {
        artifacts::install_component(component, Path::new(binary))?;
    }

    // 2. Ensure dedicated unprivileged service accounts.
    ensure_system_user(runner, "nodectl-speed")?;
    ensure_system_user(runner, "nodectl-files")?;

    // 3. Publish static Network Lab camouflage bundle from the immutable release snapshot.
    let mut bundle = BTreeMap::new();
    for name in ["index.html", "site.css", "speedtest.html", "test.js"] {
        let src = release_dir.join("website").join(name);
        let bytes =
            fs::read(&src).map_err(|e| DomainError::io(format!("read website/{name}"), e))?;
        bundle.insert(name.to_owned(), bytes);
    }
    let public_root = Path::new(PUBLIC_ROOT);
    ensure_public_dir(public_root)?;
    static_pub::publish_nonsecret_assets(
        &public_root.join("releases"),
        release_id,
        &public_root.join("current"),
        &bundle,
    )?;

    // 4. Prepare range-capable download test file.
    prepare_download_file(public_root, web.download_size_mib)?;

    // 5. Stage LibreSpeed loopback configuration (loaded via systemd LoadCredential).
    private_dir(Path::new("/etc/nodectl-services"))?;
    let ls_src = release_dir.join("web/librespeed.toml");
    let ls_bytes = fs::read(&ls_src).map_err(|e| DomainError::io("read web/librespeed.toml", e))?;
    atomic_write(Path::new(LIBRESPEED_CONFIG), &ls_bytes)?;

    // 6. Prepare private OpenList data/files directories and loopback-only config.json.
    for dir_str in [&web.openlist_data_dir, &web.openlist_files_dir] {
        let dir = Path::new(dir_str);
        if !dir.exists() {
            private_dir(dir)?;
        }
        let meta =
            fs::symlink_metadata(dir).map_err(|e| DomainError::io(format!("stat {dir_str}"), e))?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(DomainError::new(
                ErrorCode::PolicyViolation,
                format!("OpenList path must be a real directory: {dir_str}"),
            ));
        }
    }

    let ol_cfg_path = Path::new(&web.openlist_data_dir).join("config.json");
    let mut ol_cfg: Value = if ol_cfg_path.exists() {
        let raw = fs::read(&ol_cfg_path).map_err(|e| DomainError::io("read openlist config", e))?;
        serde_json::from_slice(&raw)
            .map_err(|e| DomainError::validation("invalid OpenList config.json").with_source(e))?
    } else {
        json!({
            "database": {
                "type": "sqlite3",
                "db_file": Path::new(&web.openlist_data_dir).join("data.db"),
                "table_prefix": "x_"
            },
            "log": { "enable": false },
            "temp_dir": Path::new(&web.openlist_data_dir).join("temp"),
            "s3": { "enable": false },
            "ftp": { "enable": false },
            "sftp": { "enable": false },
            "mcp": { "enable": false }
        })
    };
    if !ol_cfg.is_object() {
        return Err(DomainError::validation(
            "OpenList config.json must be a JSON object",
        ));
    }
    ol_cfg["scheme"]["address"] = json!("127.0.0.1");
    ol_cfg["scheme"]["http_port"] = json!(web.openlist_port);
    ol_cfg["scheme"]["https_port"] = json!(-1);
    ol_cfg["scheme"]["force_https"] = json!(false);
    ol_cfg["scheme"]["unix_file"] = json!("");
    ol_cfg["scheme"]["enable_h3"] = json!(false);

    let cfg_bytes = serde_json::to_vec_pretty(&ol_cfg).map_err(|e| {
        DomainError::new(ErrorCode::Internal, "encode OpenList config.json").with_source(e)
    })?;
    atomic_write(&ol_cfg_path, &cfg_bytes)?;

    // Initialize OpenList metadata and generate an initial random admin password only once.
    let admin_check = runner.run(
        &CommandSpec::new(
            "/usr/local/bin/openlist",
            ["admin", "--data", &web.openlist_data_dir],
        )
        .with_allow_non_zero(true),
    )?;
    let admin_out = String::from_utf8_lossy(&admin_check.stdout);
    if !admin_out
        .lines()
        .any(|line| line.starts_with("Admin user's username:"))
        && !Path::new(INITIAL_PASSWORD).exists()
    {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let line = format!("OPENLIST_ADMIN_PASSWORD={}\n", hex::encode(raw));
        atomic_write(Path::new(INITIAL_PASSWORD), line.as_bytes())?;
    }

    runner.run(&CommandSpec::new(
        "chown",
        [
            "--recursive",
            "--no-dereference",
            "--",
            "nodectl-files:nodectl-files",
            &web.openlist_data_dir,
        ],
    ))?;
    runner.run(&CommandSpec::new(
        "chown",
        [
            "--no-dereference",
            "--",
            "nodectl-files:nodectl-files",
            &web.openlist_files_dir,
        ],
    ))?;
    Ok(())
}

fn openlist_api(
    runner: &dyn ProcessRunner,
    port: u16,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> Result<Value, DomainError> {
    if !path.starts_with("/api/") || path.contains(['\r', '\n']) {
        return Err(DomainError::validation("invalid OpenList API path"));
    }
    let mut cfg = format!(
        "url = {}\nsilent\nshow-error\nmax-time = 10\nnoproxy = \"*\"\n",
        json!(format!("http://127.0.0.1:{port}{path}"))
    );
    if let Some(tok) = token {
        cfg.push_str(&format!(
            "header = {}\n",
            json!(format!("Authorization: {tok}"))
        ));
    }
    let tmp = tempfile::tempdir().map_err(|e| DomainError::io("create openlist api tmpdir", e))?;
    let req_path = tmp.path().join("req.json");
    if let Some(payload) = body {
        let bytes = serde_json::to_vec(&payload).map_err(|e| {
            DomainError::new(ErrorCode::Internal, "encode OpenList request").with_source(e)
        })?;
        atomic_write(&req_path, &bytes)?;
        cfg.push_str(&format!(
            "header = \"Content-Type: application/json\"\ndata-binary = {}\n",
            json!(format!("@{}", req_path.display()))
        ));
    }
    let out = runner.run(
        &CommandSpec::new("curl", ["--disable", "--config", "-"])
            .with_stdin(cfg.into_bytes())
            .with_timeout(Duration::from_secs(15)),
    )?;
    serde_json::from_slice(&out.stdout).map_err(|e| {
        DomainError::new(ErrorCode::RuntimeFailed, "invalid OpenList API response").with_source(e)
    })
}

pub fn initialize_web_services_post_start(
    runner: &dyn ProcessRunner,
    config: &Config,
) -> Result<(), DomainError> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    let Some(web) = config.web_services.as_ref().filter(|w| w.enabled) else {
        return Ok(());
    };

    // Wait for OpenList loopback readiness.
    let started = Instant::now();
    loop {
        if openlist_api(
            runner,
            web.openlist_port,
            "/api/public/settings",
            None,
            None,
        )
        .is_ok_and(|r| r["code"] == 200)
        {
            break;
        }
        if started.elapsed() >= Duration::from_secs(30) {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "OpenList loopback backend did not become ready within 30s",
            ));
        }
        thread::sleep(Duration::from_millis(250));
    }

    // Wait for LibreSpeed loopback endpoint readiness (librespeed.service uses Type=exec).
    let ls_url = format!(
        "http://127.0.0.1:{}/librespeed/empty.php",
        web.librespeed_port
    );
    let ls_started = Instant::now();
    loop {
        if runner
            .run(&CommandSpec::new(
                "curl",
                [
                    "--disable",
                    "--noproxy",
                    "*",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "5",
                    &ls_url,
                ],
            ))
            .is_ok()
        {
            break;
        }
        if ls_started.elapsed() >= Duration::from_secs(15) {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "LibreSpeed loopback backend did not become ready within 15s",
            ));
        }
        thread::sleep(Duration::from_millis(250));
    }

    // Idempotently mount Local storage for OpenList (re-mount if data/files paths changed).
    let marker = Path::new(STORAGE_MARKER);
    if marker.exists()
        && let Ok(raw) = fs::read_to_string(marker)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && val["data_dir"].as_str() == Some(web.openlist_data_dir.as_str())
        && val["files_dir"].as_str() == Some(web.openlist_files_dir.as_str())
    {
        return Ok(());
    }
    let token_out = runner
        .run(&CommandSpec::new(
            "runuser",
            [
                "-u",
                "nodectl-files",
                "--",
                "/usr/local/bin/openlist",
                "admin",
                "token",
                "--data",
                &web.openlist_data_dir,
            ],
        ))
        .or_else(|_| {
            runner.run(&CommandSpec::new(
                "/usr/local/bin/openlist",
                ["admin", "token", "--data", &web.openlist_data_dir],
            ))
        })?;
    let token_text = String::from_utf8_lossy(&token_out.stdout);
    let Some(token) = token_text
        .lines()
        .find_map(|line| line.strip_prefix("Admin token: "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            "unable to retrieve OpenList administrative token",
        ));
    };

    let list_res = openlist_api(
        runner,
        web.openlist_port,
        "/api/admin/storage/list",
        Some(token),
        None,
    )?;
    if list_res["code"] != 200 {
        return Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            "OpenList storage inventory request failed",
        ));
    }
    let existing = list_res["data"]["content"]
        .as_array()
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if !existing {
        let create_res = openlist_api(
            runner,
            web.openlist_port,
            "/api/admin/storage/create",
            Some(token),
            Some(json!({
                "mount_path": "/",
                "driver": "Local",
                "addition": json!({ "root_folder_path": web.openlist_files_dir }).to_string(),
                "web_proxy": true,
                "enable_sign": true,
                "cache_expiration": 0
            })),
        )?;
        if create_res["code"] != 200 {
            return Err(DomainError::new(
                ErrorCode::RuntimeFailed,
                "OpenList local storage creation failed",
            ));
        }
    }

    let marker_bytes = serde_json::to_vec(&json!({
        "data_dir": web.openlist_data_dir,
        "files_dir": web.openlist_files_dir
    }))
    .map_err(|e| DomainError::new(ErrorCode::Internal, "encode storage marker").with_source(e))?;
    atomic_write(marker, &marker_bytes)
}

pub fn format_web_status(config: &Config) -> String {
    if !config.serves_web() {
        return "Companion web services are disabled in node.toml.".into();
    }
    let port = if config.ports.https == 443 {
        String::new()
    } else {
        format!(":{}", config.ports.https)
    };
    let cred_note = if Path::new(INITIAL_PASSWORD).exists() {
        format!(
            "Protected initial OpenList credential: {INITIAL_PASSWORD} (run `nodectl web reveal` on a private terminal)"
        )
    } else {
        "OpenList administrator credentials are managed inside OpenList.".into()
    };
    format!(
        "Landing Page : https://{}{port}/\nLibreSpeed   : https://{}{port}/librespeed/\nSpeedtest DL : https://{}{port}/downloads/test.bin\nOpenList     : https://{}{port}/\n{cred_note}",
        config.node.domain, config.node.domain, config.node.domain, config.node.reality_domain
    )
}

pub fn reveal_initial_password() -> Result<(), DomainError> {
    let path = Path::new(INITIAL_PASSWORD);
    check_private(path, false)?;
    let raw = fs::read_to_string(path).map_err(|e| DomainError::io("read initial password", e))?;
    let password = raw
        .trim()
        .strip_prefix("OPENLIST_ADMIN_PASSWORD=")
        .ok_or_else(|| DomainError::validation("invalid OpenList credential record"))?;
    if password.len() != 64 || !password.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::validation(
            "invalid OpenList credential record format",
        ));
    }
    #[cfg(unix)]
    {
        let mut tty = fs::OpenOptions::new().write(true).open("/dev/tty").map_err(|e| {
            DomainError::io(
                "a private controlling terminal (/dev/tty) is required to reveal the initial password",
                e,
            )
        })?;
        writeln!(
            tty,
            "Initial OpenList username: admin\nInitial password (may have been changed in OpenList): {password}"
        )
        .map_err(|e| DomainError::io("write to /dev/tty", e))?;
        tty.flush()
            .map_err(|e| DomainError::io("flush /dev/tty", e))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Err(DomainError::new(
            ErrorCode::RuntimeFailed,
            "credential reveal requires a Linux controlling terminal",
        ))
    }
}
