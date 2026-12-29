//! Pre-Bastion layout, archive, and environment compatibility.

use std::path::{Path, PathBuf};
use std::process::Command;

use bastion::compat::legacy;
use bastion::exchange;
use bastion::paths::AppPaths;
use bastion::storage::Store;

fn bastion_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bastion"))
}

fn sandbox() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let config = directory.path().join("config.toml");
    let data = directory.path().join("data");
    std::fs::create_dir_all(&data).expect("data dir");
    (directory, config, data)
}

fn seed_legacy_database(data_dir: &Path, case_name: &str) -> PathBuf {
    let database = data_dir.join(legacy::DATABASE_FILE_NAME);
    let store = Store::open(&database).expect("open legacy db");
    store
        .create_investigation(case_name, "migrated case")
        .expect("create case");
    database
}

#[test]
fn legacy_database_migrates_and_keeps_rows() {
    let directory = tempfile::tempdir().expect("tempdir");
    let data = directory.path().join("data");
    std::fs::create_dir_all(&data).expect("data dir");
    seed_legacy_database(&data, "Legacy Case");
    let paths = AppPaths::new(directory.path().join("config.toml"), data.clone());
    let notice = legacy::migrate_data_dir(&paths).expect("migrate");
    assert!(notice.is_some(), "first migration must report a notice");
    let opened = Store::open(&paths.database()).expect("open migrated db");
    let names: Vec<String> = opened
        .list_investigations()
        .expect("list")
        .into_iter()
        .map(|item| item.investigation.name)
        .collect();
    assert_eq!(names, vec!["Legacy Case".to_string()]);
    assert!(
        data.join(legacy::DATABASE_FILE_NAME).exists(),
        "original database stays until the new file is verified"
    );
}

#[test]
fn second_legacy_database_migration_is_a_noop() {
    let directory = tempfile::tempdir().expect("tempdir");
    let data = directory.path().join("data");
    std::fs::create_dir_all(&data).expect("data dir");
    seed_legacy_database(&data, "Legacy Case");
    let paths = AppPaths::new(directory.path().join("config.toml"), data);
    let first = legacy::migrate_data_dir(&paths).expect("first migrate");
    assert!(first.is_some());
    let second = legacy::migrate_data_dir(&paths).expect("second migrate");
    assert!(second.is_none(), "second run must be a no-op");
    let opened = Store::open(&paths.database()).expect("open");
    assert_eq!(opened.list_investigations().expect("list").len(), 1);
}

#[test]
fn cli_migrates_legacy_database_in_throwaway_data_dir() {
    let (_directory, config, data) = sandbox();
    seed_legacy_database(&data, "Cli Legacy Case");
    let output = bastion_bin()
        .args([
            "--config",
            config.to_str().expect("utf-8"),
            "--data-dir",
            data.to_str().expect("utf-8"),
            "--json",
            "list",
        ])
        .output()
        .expect("bastion list");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Cli Legacy Case"), "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("bastion.sqlite3") || stderr.to_ascii_lowercase().contains("migrat"),
        "expected one migration notice, got {stderr}"
    );
}

#[test]
fn legacy_archive_format_still_imports() {
    let directory = tempfile::tempdir().expect("tempdir");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/archives/v1-minimal/investigation.osint.json");
    let original = std::fs::read_to_string(&fixture).expect("read fixture");
    let legacy_json = original.replace(exchange::ARCHIVE_FORMAT, legacy::ARCHIVE_FORMAT);
    assert_ne!(legacy_json, original);
    let archive_dir = directory.path().join("legacy-archive");
    std::fs::create_dir_all(&archive_dir).expect("archive dir");
    let archive_path = archive_dir.join(exchange::MANIFEST_NAME);
    std::fs::write(&archive_path, legacy_json).expect("write legacy archive");
    let parsed = exchange::parse_archive_json(
        &std::fs::read_to_string(&archive_path).expect("read written"),
    )
    .expect("legacy archive parses");
    assert_eq!(parsed.format, exchange::ARCHIVE_FORMAT);
    assert_eq!(parsed.investigation_name(), "v1 fixture");
    let mut store = Store::open_in_memory().expect("store");
    let paths = AppPaths::new(
        directory.path().join("config.toml"),
        directory.path().join("data"),
    );
    paths.ensure_dirs().expect("dirs");
    let imported =
        exchange::import_investigation(&mut store, &archive_path, &paths, false).expect("import");
    assert_eq!(imported.investigation.name, "v1 fixture");
    assert_eq!(imported.pages.len(), 1);
}

#[test]
fn legacy_env_var_prints_replacement_warning() {
    let (_directory, config, data) = sandbox();
    let output = bastion_bin()
        .env(legacy::DATA_DIR_ENV, &data)
        .args([
            "--config",
            config.to_str().expect("utf-8"),
            "--data-dir",
            data.to_str().expect("utf-8"),
            "list",
        ])
        .output()
        .expect("bastion list");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(legacy::DATA_DIR_ENV),
        "warning must name the retired variable: {stderr}"
    );
    assert!(
        stderr.contains("BASTION_DATA_DIR"),
        "warning must name the replacement: {stderr}"
    );
}

trait InvestigationName {
    fn investigation_name(&self) -> &str;
}

impl InvestigationName for exchange::ArchiveManifest {
    fn investigation_name(&self) -> &str {
        &self.data.investigation.name
    }
}

#[tokio::test]
async fn api_accepts_bastion_token_header_and_bearer() {
    let store = Store::open_in_memory().expect("store");
    let router = bastion::api::router(store, "secret-token");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let bearer = client
        .get(format!("{base}/v1/investigations"))
        .header("Authorization", "Bearer secret-token")
        .send()
        .await
        .expect("bearer");
    assert_eq!(bearer.status(), reqwest::StatusCode::OK);
    let header = client
        .get(format!("{base}/v1/investigations"))
        .header("X-Bastion-Token", "secret-token")
        .send()
        .await
        .expect("header");
    assert_eq!(header.status(), reqwest::StatusCode::OK);
    let retired = client
        .get(format!("{base}/v1/investigations"))
        .header(legacy::API_TOKEN_HEADER, "secret-token")
        .send()
        .await
        .expect("retired header");
    assert_eq!(retired.status(), reqwest::StatusCode::UNAUTHORIZED);
}
