//! CLI round-trip for KAC / I&W tradecraft against a throwaway data dir.

use std::path::{Path, PathBuf};
use std::process::Command;

use bastion::model::{Confidence, EntityKind, Fields, Marking, NewSource, Provenance, SourceKind};
use bastion::paths::AppPaths;
use bastion::storage::{NewFinding, NewSourceRecord, Store, migrations};
use rusqlite::Connection;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bastion"))
}

fn sandbox() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().expect("tempdir");
    let config = directory.path().join("config.toml");
    let data = directory.path().join("data");
    let paths = AppPaths::new(config.clone(), data.clone());
    paths.ensure_dirs().expect("dirs");
    (directory, config, data)
}

fn run(config: &Path, data: &Path, args: &[&str]) -> std::process::Output {
    bin()
        .args([
            "--config",
            config.to_str().expect("utf-8"),
            "--data-dir",
            data.to_str().expect("utf-8"),
        ])
        .args(args)
        .output()
        .expect("bastion")
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn doctor_reports_schema_19() {
    let (_guard, config, data) = sandbox();
    let output = run(&config, &data, &["doctor"]);
    assert!(
        output.status.success(),
        "doctor failed: {}",
        stderr(&output)
    );
    let text = stdout(&output);
    assert!(
        text.contains("schema 19"),
        "doctor should report schema 19, got {text}"
    );
}

#[test]
fn v18_to_v19_migration_is_idempotent() {
    let (_guard, _config, data) = sandbox();
    let paths = AppPaths::new(data.join("config.toml"), data.clone());
    paths.ensure_dirs().expect("dirs");
    let db = paths.database();
    {
        let mut connection = Connection::open(&db).expect("open");
        let applied = migrations::migrate(&mut connection).expect("migrate");
        assert!(applied >= 19);
        assert_eq!(
            migrations::current_version(&connection).expect("version"),
            19
        );
        assert_eq!(migrations::migrate(&mut connection).expect("again"), 0);
    }
    let store = Store::open(&db).expect("store");
    assert_eq!(store.schema_version().expect("schema"), 19);
}

#[test]
fn tradecraft_cli_round_trip_add_evaluate_and_reject_bad_input() {
    let (_guard, config, data) = sandbox();
    let paths = AppPaths::new(config.clone(), data.clone());
    paths.ensure_dirs().expect("dirs");
    let mut store = Store::open(&paths.database()).expect("store");
    let investigation = store
        .create_investigation("Tradecraft CLI", "")
        .expect("case");
    store
        .add_entity(
            investigation.id,
            EntityKind::Domain,
            "example.com",
            Provenance::Collected,
            None,
        )
        .expect("entity");
    store
        .create_finding(NewFinding {
            investigation_id: investigation.id,
            page_id: None,
            title: "Observed exfil".into(),
            details: "tag:exfil".into(),
            confidence: Confidence::Medium,
            provenance: Provenance::Analyst,
            source_ids: Vec::new(),
        })
        .expect("finding");
    let other = store.create_investigation("Other Case", "").expect("other");
    drop(store);

    let created = run(
        &config,
        &data,
        &[
            "tradecraft",
            "add-assumption",
            "--case",
            "Tradecraft CLI",
            "--statement",
            "The domain is attacker owned",
            "--rationale",
            "shared hosting",
            "--sensitivity",
            "critical",
            "--confidence",
            "40",
            "--status",
            "unverified",
            "--tlp",
            "tlp:green",
            "--json",
        ],
    );
    assert!(
        created.status.success(),
        "add-assumption failed: {}",
        stderr(&created)
    );
    let created_json: serde_json::Value =
        serde_json::from_slice(&created.stdout).expect("assumption json");
    let assumption_id = created_json["id"].as_str().expect("id").to_string();
    assert_eq!(created_json["provenance"], "analyst");
    assert_eq!(created_json["status"], "unverified");

    let too_sure = run(
        &config,
        &data,
        &[
            "tradecraft",
            "add-assumption",
            "--case",
            "Tradecraft CLI",
            "--statement",
            "Too sure",
            "--confidence",
            "101",
        ],
    );
    assert!(!too_sure.status.success(), "confidence > 100 must fail");

    let confirm = run(
        &config,
        &data,
        &[
            "tradecraft",
            "add-indicator",
            "--case",
            "Tradecraft CLI",
            "--title",
            "Domain present",
            "--assumption",
            &assumption_id,
            "--severity",
            "watch",
            "--direction",
            "confirms",
            "--rule-json",
            r#"{"type":"entity_kind_count_at_least","entity_kind":"domain","min_count":1}"#,
            "--json",
        ],
    );
    assert!(
        confirm.status.success(),
        "add-indicator confirm failed: {}",
        stderr(&confirm)
    );

    let refute = run(
        &config,
        &data,
        &[
            "tradecraft",
            "add-indicator",
            "--case",
            "Tradecraft CLI",
            "--title",
            "Exfil tag",
            "--assumption",
            &assumption_id,
            "--severity",
            "warning",
            "--direction",
            "refutes",
            "--rule-json",
            r#"{"type":"finding_tag_present","tag":"exfil"}"#,
            "--json",
        ],
    );
    assert!(
        refute.status.success(),
        "add-indicator refute failed: {}",
        stderr(&refute)
    );

    let cross = run(
        &config,
        &data,
        &[
            "tradecraft",
            "add-indicator",
            "--case",
            "Other Case",
            "--title",
            "Cross case",
            "--assumption",
            &assumption_id,
            "--rule-json",
            r#"{"type":"finding_tag_present","tag":"exfil"}"#,
        ],
    );
    assert!(
        !cross.status.success(),
        "cross-case assumption_id must fail: {}",
        stdout(&cross)
    );
    let _ = other;

    let listed = run(
        &config,
        &data,
        &["tradecraft", "list", "--case", "Tradecraft CLI", "--json"],
    );
    assert!(listed.status.success(), "list failed: {}", stderr(&listed));
    let listed_json: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("list json");
    assert_eq!(
        listed_json["assumptions"]
            .as_array()
            .expect("assumptions")
            .len(),
        1
    );
    assert_eq!(
        listed_json["indicators"]
            .as_array()
            .expect("indicators")
            .len(),
        2
    );

    let evaluated = run(
        &config,
        &data,
        &[
            "tradecraft",
            "evaluate",
            "--case",
            "Tradecraft CLI",
            "--json",
        ],
    );
    assert!(
        evaluated.status.success(),
        "evaluate failed: {}",
        stderr(&evaluated)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&evaluated.stdout).expect("evaluate json");
    assert_eq!(report["summary"]["triggered_warnings_count"], 2);
    assert_eq!(report["summary"]["refuting_triggers_count"], 1);
    assert_eq!(report["summary"]["critical_unverified_count"], 1);
    assert_eq!(report["review_recommended"], true);
    assert_eq!(report["assumptions"][0]["status"], "unverified");

    let updated = run(
        &config,
        &data,
        &[
            "tradecraft",
            "set-status",
            &assumption_id,
            "--status",
            "fragile",
            "--json",
        ],
    );
    assert!(
        updated.status.success(),
        "set-status failed: {}",
        stderr(&updated)
    );
    let updated_json: serde_json::Value =
        serde_json::from_slice(&updated.stdout).expect("status json");
    assert_eq!(updated_json["status"], "fragile");
}

#[test]
fn evaluate_does_not_leak_above_ceiling_records() {
    let (_guard, config, data) = sandbox();
    let paths = AppPaths::new(config.clone(), data.clone());
    paths.ensure_dirs().expect("dirs");
    let mut store = Store::open(&paths.database()).expect("store");
    let investigation = store
        .create_investigation("Tradecraft TLP", "")
        .expect("case");
    store
        .set_marking(investigation.id, Marking::TlpGreen)
        .expect("marking");
    let entity_id = store
        .add_entity(
            investigation.id,
            EntityKind::Domain,
            "classified-host.example",
            Provenance::Collected,
            None,
        )
        .expect("entity");
    store
        .set_entity_marking(entity_id, Marking::TlpRed)
        .expect("entity marking");
    let mut source_fields = Fields::new();
    source_fields.set("marking", Marking::TlpRed.as_str());
    let mut classified_source =
        NewSource::collected(SourceKind::File, "analyst", "classified-source");
    classified_source.fields = source_fields;
    classified_source.provenance = Provenance::Analyst;
    let source = store
        .add_source(NewSourceRecord {
            investigation_id: investigation.id,
            page_id: None,
            job_id: None,
            source: classified_source,
        })
        .expect("source");
    store
        .create_finding(NewFinding {
            investigation_id: investigation.id,
            page_id: None,
            title: "classified-finding-title".into(),
            details: "secret-exfil-tag".into(),
            confidence: Confidence::High,
            provenance: Provenance::Analyst,
            source_ids: vec![source.id],
        })
        .expect("finding");
    drop(store);

    let created = run(
        &config,
        &data,
        &[
            "tradecraft",
            "add-assumption",
            "--case",
            "Tradecraft TLP",
            "--statement",
            "classified-assumption",
            "--tlp",
            "tlp:red",
            "--json",
        ],
    );
    assert!(created.status.success(), "{}", stderr(&created));

    let indicator = run(
        &config,
        &data,
        &[
            "tradecraft",
            "add-indicator",
            "--case",
            "Tradecraft TLP",
            "--title",
            "classified-indicator-title",
            "--direction",
            "refutes",
            "--rule-json",
            r#"{"type":"entity_label_matches","substring":"classified-host.example"}"#,
            "--tlp",
            "tlp:red",
            "--json",
        ],
    );
    assert!(indicator.status.success(), "{}", stderr(&indicator));

    let visible = run(
        &config,
        &data,
        &[
            "tradecraft",
            "add-indicator",
            "--case",
            "Tradecraft TLP",
            "--title",
            "Visible refute",
            "--direction",
            "refutes",
            "--rule-json",
            r#"{"type":"finding_tag_present","tag":"secret-exfil-tag"}"#,
            "--json",
        ],
    );
    assert!(visible.status.success(), "{}", stderr(&visible));

    let listed = run(
        &config,
        &data,
        &[
            "tradecraft",
            "list",
            "--case",
            "Tradecraft TLP",
            "--max-tlp",
            "tlp:green",
            "--json",
        ],
    );
    assert!(listed.status.success(), "list failed: {}", stderr(&listed));
    let listed_text = stdout(&listed);
    for leak in [
        "classified-assumption",
        "classified-indicator-title",
        "classified-host.example",
    ] {
        assert!(
            !listed_text.contains(leak),
            "list leaked {leak}: {listed_text}"
        );
    }

    let evaluated = run(
        &config,
        &data,
        &[
            "tradecraft",
            "evaluate",
            "--case",
            "Tradecraft TLP",
            "--max-tlp",
            "tlp:green",
            "--json",
        ],
    );
    assert!(
        evaluated.status.success(),
        "evaluate failed: {}",
        stderr(&evaluated)
    );
    let text = stdout(&evaluated);
    // Visible indicator rules may name the matcher they were written against.
    // Withheld case records, assumption statements, and indicator titles must not.
    for leak in [
        "classified-host.example",
        "classified-finding-title",
        "classified-assumption",
        "classified-indicator-title",
    ] {
        assert!(!text.contains(leak), "evaluate leaked {leak}: {text}");
    }
    let report: serde_json::Value = serde_json::from_slice(&evaluated.stdout).expect("json");
    assert_eq!(report["summary"]["triggered_warnings_count"], 0);
    let evaluations = report["evaluations"].as_array().expect("evaluations");
    assert!(evaluations.iter().all(|evaluation| {
        evaluation["matched_record_ids"]
            .as_array()
            .expect("matched_record_ids")
            .is_empty()
    }));
}
