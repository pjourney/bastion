//! Pre-Bastion names kept solely so existing data, archives, playbooks, evidence
//! batches, and STIX bundles still open after the rename.
//!
//! Nothing else in the tree may mention these retired identifiers. Environment
//! variables and the old API header are not honoured; a set retired variable
//! produces one warning that names the `BASTION_*` replacement.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use color_eyre::eyre::{Result, WrapErr, bail};
use rusqlite::Connection;
use serde_json::Value;

use crate::paths::AppPaths;

/// Retired application directory name used for platform config and data paths.
pub const APPLICATION_NAME: &str = "os-int";
/// Retired SQLite filename inside the data directory.
pub const DATABASE_FILE_NAME: &str = "os-int.sqlite3";
/// Retired investigation archive `format` tag.
pub const ARCHIVE_FORMAT: &str = "os-int-investigation";
/// Retired playbook YAML `format` tag.
pub const PLAYBOOK_FORMAT: &str = "os-int-playbook";
/// Retired evidence-batch envelope `format` tag.
pub const BATCH_FORMAT: &str = "os-int-evidence-batch";
/// Retired agent action fence language tag (without the opening backticks).
pub const ACTIONS_FENCE: &str = "os-int-actions";
/// Retired graph-lens SavedView description prefix.
pub const GRAPH_LENS_PREFIX: &str = "os-int:graph-lens-v1:";
/// Retired STIX custom-property prefix (`x_osint_`).
pub const STIX_PROPERTY_PREFIX: &str = "x_osint_";
/// Retired STIX custom object type prefix (`x-osint-`).
pub const STIX_TYPE_PREFIX: &str = "x-osint-";
/// Retired HTTP token header.
pub const API_TOKEN_HEADER: &str = "x-osint-token";
/// Retired data-directory environment variable.
pub const DATA_DIR_ENV: &str = "OS_INT_DATA_DIR";
/// Retired config-file environment variable.
pub const CONFIG_ENV: &str = "OS_INT_CONFIG";
/// Retired API token environment variable.
pub const API_TOKEN_ENV: &str = "OS_INT_API_TOKEN";
/// Retired plain-mode environment variable.
pub const PLAIN_ENV: &str = "OS_INT_PLAIN";
/// Prefix shared by every retired environment variable.
pub const ENV_PREFIX: &str = "OS_INT_";
/// Domain-separation prefix used by pre-Bastion release attestations.
pub const RELEASE_DOMAIN_PREFIX: &[u8] = b"os-int-release-attestation-v1\n";

const CURRENT_APPLICATION_NAME: &str = "bastion";
const CURRENT_DATABASE_FILE_NAME: &str = "bastion.sqlite3";
const CURRENT_ARCHIVE_FORMAT: &str = "bastion-investigation";
const CURRENT_PLAYBOOK_FORMAT: &str = "bastion-playbook";
const CURRENT_BATCH_FORMAT: &str = "bastion-evidence-batch";
const CURRENT_GRAPH_LENS_PREFIX: &str = "bastion:graph-lens-v1:";
const CURRENT_STIX_PROPERTY_PREFIX: &str = "x_bastion_";
const CURRENT_STIX_TYPE_PREFIX: &str = "x-bastion-";
const TEMP_DATABASE_SUFFIX: &str = ".migrating";

/// Maps a retired archive, playbook, or evidence-batch format tag to the current tag.
pub fn normalize_format_tag(format: &str) -> &str {
    match format {
        ARCHIVE_FORMAT => CURRENT_ARCHIVE_FORMAT,
        PLAYBOOK_FORMAT => CURRENT_PLAYBOOK_FORMAT,
        BATCH_FORMAT => CURRENT_BATCH_FORMAT,
        other => other,
    }
}

/// True when `format` is the retired or current investigation archive tag.
pub fn is_archive_format(format: &str) -> bool {
    format == ARCHIVE_FORMAT || format == CURRENT_ARCHIVE_FORMAT
}

/// True when `format` is the retired or current evidence-batch tag.
pub fn is_batch_format(format: &str) -> bool {
    format == BATCH_FORMAT || format == CURRENT_BATCH_FORMAT
}

/// True when `format` is the retired or current playbook tag.
pub fn is_playbook_format(format: &str) -> bool {
    format == PLAYBOOK_FORMAT || format == CURRENT_PLAYBOOK_FORMAT
}

/// Rewrites a retired graph-lens envelope prefix to the current prefix.
pub fn normalize_graph_lens_description(description: &str) -> String {
    match description.strip_prefix(GRAPH_LENS_PREFIX) {
        Some(rest) => format!("{CURRENT_GRAPH_LENS_PREFIX}{rest}"),
        None => description.to_string(),
    }
}

/// Rewrites retired STIX custom properties and object types in place.
///
/// Walks the tree iteratively so a hostile nested document cannot overflow the stack.
pub fn normalize_stix_value(value: &mut Value) {
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            Value::Object(map) => {
                let keys: Vec<String> = map.keys().cloned().collect();
                for key in keys {
                    if let Some(rest) = key.strip_prefix(STIX_PROPERTY_PREFIX)
                        && let Some(entry) = map.remove(&key)
                    {
                        map.insert(format!("{CURRENT_STIX_PROPERTY_PREFIX}{rest}"), entry);
                    }
                }
                if let Some(Value::String(kind)) = map.get_mut("type")
                    && let Some(rest) = kind.strip_prefix(STIX_TYPE_PREFIX)
                {
                    *kind = format!("{CURRENT_STIX_TYPE_PREFIX}{rest}");
                }
                if let Some(id) = map.get_mut("id")
                    && let Value::String(text) = id
                    && let Some(rest) = text.strip_prefix(STIX_TYPE_PREFIX)
                {
                    *text = format!("{CURRENT_STIX_TYPE_PREFIX}{rest}");
                }
                for child in map.values_mut() {
                    stack.push(child);
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            _ => {}
        }
    }
}

/// One warning per retired `OS_INT_*` variable that is currently set.
pub fn legacy_env_warnings() -> Vec<String> {
    let mut warnings = Vec::new();
    for (key, _) in std::env::vars_os() {
        let Some(name) = key.to_str() else {
            continue;
        };
        if let Some(warning) = warning_for_env_name(name) {
            warnings.push(warning);
        }
    }
    warnings.sort();
    warnings.dedup();
    warnings
}

/// Builds the warning text for one retired environment variable name.
pub fn warning_for_env_name(name: &str) -> Option<String> {
    let suffix = name.strip_prefix(ENV_PREFIX)?;
    if suffix.is_empty() {
        return None;
    }
    Some(format!("{name} is ignored; set BASTION_{suffix} instead"))
}

/// Prints one retired-environment warning to stderr. Safe to call more than once.
pub fn warn_legacy_env() {
    let warnings = legacy_env_warnings();
    if warnings.is_empty() {
        return;
    }
    eprintln!("{}", warnings.join("; "));
}

/// Migrates a throwaway or platform data directory from the retired layout.
///
/// Returns a notice when a copy ran. A second call is a no-op once
/// `bastion.sqlite3` exists. The original database is left in place.
pub fn migrate_data_dir(paths: &AppPaths) -> Result<Option<String>> {
    migrate_database_file(&paths.data_dir)
}

/// If the Bastion data directory has no database and the retired directory does,
/// copy the retired tree into the Bastion directory, then rename the database file.
pub fn migrate_platform_data_dir(bastion_dir: &Path, legacy_dir: &Path) -> Result<Option<String>> {
    if bastion_dir.join(CURRENT_DATABASE_FILE_NAME).exists() {
        return Ok(None);
    }
    if !legacy_dir.exists() {
        return migrate_database_file(bastion_dir);
    }
    if !bastion_dir.exists() {
        copy_dir_crash_safe(legacy_dir, bastion_dir)?;
    } else if !directory_has_entries(bastion_dir)? {
        copy_dir_contents(legacy_dir, bastion_dir)?;
    }
    migrate_database_file(bastion_dir)
}

/// Copies a retired config file into the Bastion config path when the new file is absent.
pub fn migrate_config_file(bastion_config: &Path, legacy_config: &Path) -> Result<Option<String>> {
    if bastion_config.exists() || !legacy_config.exists() {
        return Ok(None);
    }
    if let Some(parent) = bastion_config.parent() {
        fs::create_dir_all(parent)
            .wrap_err_with(|| format!("could not create {}", parent.display()))?;
    }
    copy_file_crash_safe(legacy_config, bastion_config)?;
    Ok(Some(format!(
        "copied retired config {} to {}",
        legacy_config.display(),
        bastion_config.display()
    )))
}

fn migrate_database_file(data_dir: &Path) -> Result<Option<String>> {
    let current = data_dir.join(CURRENT_DATABASE_FILE_NAME);
    if current.exists() {
        return Ok(None);
    }
    let retired = data_dir.join(DATABASE_FILE_NAME);
    if !retired.exists() {
        return Ok(None);
    }
    copy_sqlite_crash_safe(&retired, &current)?;
    verify_sqlite_opens(&current)?;
    Ok(Some(format!(
        "migrated retired database {} to {}",
        retired.display(),
        current.display()
    )))
}

fn copy_sqlite_crash_safe(source: &Path, destination: &Path) -> Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)
            .wrap_err_with(|| format!("could not create {}", parent.display()))?;
    }
    let temporary = destination.with_file_name(format!(
        "{}{TEMP_DATABASE_SUFFIX}",
        destination
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(CURRENT_DATABASE_FILE_NAME)
    ));
    if temporary.exists() {
        fs::remove_file(&temporary)
            .wrap_err_with(|| format!("could not remove {}", temporary.display()))?;
    }
    copy_file_crash_safe(source, &temporary)?;
    copy_sidecar_if_present(source, &temporary, "-wal")?;
    copy_sidecar_if_present(source, &temporary, "-shm")?;
    fs::rename(&temporary, destination).wrap_err_with(|| {
        format!(
            "could not rename {} to {}",
            temporary.display(),
            destination.display()
        )
    })?;
    rename_sidecar_if_present(&temporary, destination, "-wal")?;
    rename_sidecar_if_present(&temporary, destination, "-shm")?;
    Ok(())
}

fn copy_sidecar_if_present(source: &Path, destination: &Path, suffix: &str) -> Result<()> {
    let from = sqlite_sidecar(source, suffix);
    if !from.exists() {
        return Ok(());
    }
    let to = sqlite_sidecar(destination, suffix);
    copy_file_crash_safe(&from, &to)
}

fn rename_sidecar_if_present(source: &Path, destination: &Path, suffix: &str) -> Result<()> {
    let from = sqlite_sidecar(source, suffix);
    if !from.exists() {
        return Ok(());
    }
    let to = sqlite_sidecar(destination, suffix);
    fs::rename(&from, &to)
        .wrap_err_with(|| format!("could not rename {} to {}", from.display(), to.display()))?;
    Ok(())
}

fn sqlite_sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut raw: OsString = path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn copy_file_crash_safe(source: &Path, destination: &Path) -> Result<()> {
    let mut input =
        File::open(source).wrap_err_with(|| format!("could not read {}", source.display()))?;
    let mut output = File::create(destination)
        .wrap_err_with(|| format!("could not write {}", destination.display()))?;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = input
            .read(&mut buffer)
            .wrap_err_with(|| format!("could not read {}", source.display()))?;
        if read == 0 {
            break;
        }
        output
            .write_all(&buffer[..read])
            .wrap_err_with(|| format!("could not write {}", destination.display()))?;
    }
    output
        .sync_all()
        .wrap_err_with(|| format!("could not sync {}", destination.display()))?;
    Ok(())
}

fn verify_sqlite_opens(path: &Path) -> Result<()> {
    let connection = Connection::open(path)
        .wrap_err_with(|| format!("migrated database {} did not open", path.display()))?;
    connection
        .query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })
        .wrap_err_with(|| format!("migrated database {} failed verification", path.display()))?;
    Ok(())
}

fn copy_dir_crash_safe(source: &Path, destination: &Path) -> Result<()> {
    let temporary = destination.with_file_name(format!(
        "{}.migrating",
        destination
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(CURRENT_APPLICATION_NAME)
    ));
    if temporary.exists() {
        fs::remove_dir_all(&temporary)
            .wrap_err_with(|| format!("could not remove {}", temporary.display()))?;
    }
    copy_dir_contents(source, &temporary)?;
    fs::rename(&temporary, destination).wrap_err_with(|| {
        format!(
            "could not rename {} to {}",
            temporary.display(),
            destination.display()
        )
    })?;
    Ok(())
}

fn copy_dir_contents(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)
        .wrap_err_with(|| format!("could not create {}", destination.display()))?;
    for entry in
        fs::read_dir(source).wrap_err_with(|| format!("could not read {}", source.display()))?
    {
        let entry = entry.wrap_err_with(|| format!("could not read {}", source.display()))?;
        let from = entry.path();
        let to = destination.join(entry.file_name());
        let file_type = entry
            .file_type()
            .wrap_err_with(|| format!("could not stat {}", from.display()))?;
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            copy_dir_contents(&from, &to)?;
        } else if file_type.is_file() {
            copy_file_crash_safe(&from, &to)?;
        }
    }
    Ok(())
}

fn directory_has_entries(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    Ok(fs::read_dir(path)
        .wrap_err_with(|| format!("could not read {}", path.display()))?
        .next()
        .is_some())
}

/// Retired platform project directories for config and data.
pub fn legacy_project_dirs() -> Result<(PathBuf, PathBuf)> {
    let dirs = directories::ProjectDirs::from("", "", APPLICATION_NAME).ok_or_else(|| {
        color_eyre::eyre::eyre!("could not determine a home directory for configuration and data")
    })?;
    Ok((
        dirs.config_dir().to_path_buf(),
        dirs.data_dir().to_path_buf(),
    ))
}

/// Current Bastion platform project directories for config and data.
pub fn current_project_dirs() -> Result<(PathBuf, PathBuf)> {
    let dirs =
        directories::ProjectDirs::from("", "", CURRENT_APPLICATION_NAME).ok_or_else(|| {
            color_eyre::eyre::eyre!(
                "could not determine a home directory for configuration and data"
            )
        })?;
    Ok((
        dirs.config_dir().to_path_buf(),
        dirs.data_dir().to_path_buf(),
    ))
}

/// Ensures a migrated database is present when only the retired file exists.
pub fn prepare_database_path(data_dir: &Path) -> Result<PathBuf> {
    migrate_database_file(data_dir)?;
    let current = data_dir.join(CURRENT_DATABASE_FILE_NAME);
    if current.exists() {
        return Ok(current);
    }
    let retired = data_dir.join(DATABASE_FILE_NAME);
    if retired.exists() {
        bail!(
            "retired database {} is present but {} was not created",
            retired.display(),
            current.display()
        );
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_format_tag_rewrites_retired_tags() {
        assert_eq!(normalize_format_tag(ARCHIVE_FORMAT), CURRENT_ARCHIVE_FORMAT);
        assert_eq!(
            normalize_format_tag(PLAYBOOK_FORMAT),
            CURRENT_PLAYBOOK_FORMAT
        );
        assert_eq!(normalize_format_tag(BATCH_FORMAT), CURRENT_BATCH_FORMAT);
        assert_eq!(
            normalize_format_tag(CURRENT_ARCHIVE_FORMAT),
            CURRENT_ARCHIVE_FORMAT
        );
    }

    #[test]
    fn warning_for_env_name_names_the_replacement() {
        let warning = warning_for_env_name(DATA_DIR_ENV).expect("warning");
        assert!(warning.contains(DATA_DIR_ENV));
        assert!(warning.contains("BASTION_DATA_DIR"));
        assert!(warning_for_env_name("BASTION_DATA_DIR").is_none());
    }

    #[test]
    fn normalize_stix_value_rewrites_custom_properties() {
        let mut value = serde_json::json!({
            "type": "x-osint-entity",
            "x_osint_kind": "domain"
        });
        normalize_stix_value(&mut value);
        assert_eq!(value["type"], "x-bastion-entity");
        assert_eq!(value["x_bastion_kind"], "domain");
        assert!(value.get("x_osint_kind").is_none());
    }
}
