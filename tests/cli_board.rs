//! CLI round-trip for persistent investigation boards against a throwaway data dir.

use std::path::{Path, PathBuf};
use std::process::Command;

use bastion::model::{Confidence, EntityKind, Provenance};
use bastion::paths::AppPaths;
use bastion::storage::{NewFinding, Store};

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
fn board_cli_round_trip_create_add_connect_export() {
    let (_guard, config, data) = sandbox();
    let paths = AppPaths::new(config.clone(), data.clone());
    paths.ensure_dirs().expect("dirs");
    let mut store = Store::open(&paths.database()).expect("store");
    let investigation = store.create_investigation("Board CLI", "").expect("case");
    let entity_id = store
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
            title: "Analyst note".into(),
            details: String::new(),
            confidence: Confidence::Medium,
            provenance: Provenance::Analyst,
            source_ids: Vec::new(),
        })
        .expect("finding");
    drop(store);

    let created = run(
        &config,
        &data,
        &[
            "board",
            "create",
            "--case",
            "Board CLI",
            "--title",
            "Link chart",
            "--tlp",
            "tlp:green",
            "--json",
        ],
    );
    assert!(
        created.status.success(),
        "create failed: {}",
        stderr(&created)
    );
    let created_json: serde_json::Value =
        serde_json::from_slice(&created.stdout).expect("create json");
    let board_id = created_json["id"].as_str().expect("board id").to_string();

    let listed = run(
        &config,
        &data,
        &["board", "list", "--case", "Board CLI", "--json"],
    );
    assert!(listed.status.success(), "list failed: {}", stderr(&listed));
    let listed_json: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("list json");
    assert_eq!(listed_json.as_array().expect("array").len(), 1);

    let entity_node = run(
        &config,
        &data,
        &[
            "board",
            "add-node",
            &board_id,
            "--kind",
            "entity",
            "--entity",
            &entity_id.to_string(),
            "--x",
            "10",
            "--y",
            "20",
            "--json",
        ],
    );
    assert!(
        entity_node.status.success(),
        "add entity failed: {}",
        stderr(&entity_node)
    );
    let entity_json: serde_json::Value =
        serde_json::from_slice(&entity_node.stdout).expect("entity node json");
    let entity_node_id = entity_json["id"].as_str().expect("node id").to_string();
    assert_eq!(entity_json["provenance"], "collected");

    let note_node = run(
        &config,
        &data,
        &[
            "board",
            "add-node",
            &board_id,
            "--kind",
            "note",
            "--title",
            "Lead",
            "--body",
            "follow up",
            "--x",
            "80",
            "--y",
            "20",
            "--json",
        ],
    );
    assert!(
        note_node.status.success(),
        "add note failed: {}",
        stderr(&note_node)
    );
    let note_json: serde_json::Value =
        serde_json::from_slice(&note_node.stdout).expect("note json");
    let note_node_id = note_json["id"].as_str().expect("note id").to_string();
    assert_eq!(note_json["provenance"], "analyst");

    let moved = run(
        &config,
        &data,
        &[
            "board",
            "move-node",
            &board_id,
            &note_node_id,
            "--x",
            "90",
            "--y",
            "30",
        ],
    );
    assert!(moved.status.success(), "move failed: {}", stderr(&moved));

    let connected = run(
        &config,
        &data,
        &[
            "board",
            "connect",
            &board_id,
            "--from",
            &entity_node_id,
            "--to",
            &note_node_id,
            "--label",
            "supports",
            "--style",
            "supports",
        ],
    );
    assert!(
        connected.status.success(),
        "connect failed: {}",
        stderr(&connected)
    );

    let shown = run(&config, &data, &["board", "show", &board_id, "--json"]);
    assert!(shown.status.success(), "show failed: {}", stderr(&shown));
    let shown_json: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("show json");
    assert_eq!(shown_json["nodes"].as_array().expect("nodes").len(), 2);
    assert_eq!(
        shown_json["connectors"]
            .as_array()
            .expect("connectors")
            .len(),
        1
    );

    let svg_path = data.join("board.svg");
    let exported = run(
        &config,
        &data,
        &[
            "board",
            "export",
            &board_id,
            "--format",
            "svg",
            "--output",
            svg_path.to_str().expect("utf-8"),
        ],
    );
    assert!(
        exported.status.success(),
        "export failed: {}",
        stderr(&exported)
    );
    let svg = std::fs::read_to_string(&svg_path).expect("svg");
    assert!(svg.contains("<svg"));
    assert!(svg.contains("example.com") || svg.contains("Lead"));

    let nan = run(
        &config,
        &data,
        &[
            "board", "add-node", &board_id, "--kind", "note", "--title", "bad", "--x", "NaN",
            "--y", "0",
        ],
    );
    assert!(!nan.status.success(), "NaN coordinates must fail");

    let looped = run(
        &config,
        &data,
        &[
            "board",
            "connect",
            &board_id,
            "--from",
            &note_node_id,
            "--to",
            &note_node_id,
            "--label",
            "loop",
        ],
    );
    assert!(!looped.status.success(), "self-loop must fail");

    let deleted = run(&config, &data, &["board", "delete", &board_id]);
    assert!(
        deleted.status.success(),
        "delete failed: {}",
        stderr(&deleted)
    );
}

#[test]
fn board_show_and_export_do_not_leak_above_ceiling() {
    let (_guard, config, data) = sandbox();
    let paths = AppPaths::new(config.clone(), data.clone());
    paths.ensure_dirs().expect("dirs");
    let mut store = Store::open(&paths.database()).expect("store");
    let investigation = store.create_investigation("Board TLP", "").expect("case");
    store
        .set_marking(investigation.id, bastion::model::Marking::TlpRed)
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
    drop(store);

    let created = run(
        &config,
        &data,
        &[
            "board",
            "create",
            "--case",
            "Board TLP",
            "--title",
            "Secret Chart",
            "--tlp",
            "tlp:red",
            "--json",
        ],
    );
    assert!(created.status.success(), "{}", stderr(&created));
    let board_id =
        serde_json::from_slice::<serde_json::Value>(&created.stdout).expect("json")["id"]
            .as_str()
            .expect("id")
            .to_string();
    let added = run(
        &config,
        &data,
        &[
            "board",
            "add-node",
            &board_id,
            "--kind",
            "entity",
            "--entity",
            &entity_id.to_string(),
            "--x",
            "0",
            "--y",
            "0",
        ],
    );
    assert!(added.status.success(), "{}", stderr(&added));
    let note = run(
        &config,
        &data,
        &[
            "board",
            "add-node",
            &board_id,
            "--kind",
            "note",
            "--title",
            "classified-note",
            "--body",
            "do-not-leak-body",
            "--x",
            "40",
            "--y",
            "0",
        ],
    );
    assert!(note.status.success(), "{}", stderr(&note));

    let shown = run(
        &config,
        &data,
        &[
            "board",
            "show",
            &board_id,
            "--max-tlp",
            "tlp:green",
            "--json",
        ],
    );
    assert!(shown.status.success(), "{}", stderr(&shown));
    let shown_text = stdout(&shown);
    let exported = run(
        &config,
        &data,
        &[
            "board",
            "export",
            &board_id,
            "--format",
            "svg",
            "--max-tlp",
            "tlp:green",
        ],
    );
    assert!(exported.status.success(), "{}", stderr(&exported));
    let svg = stdout(&exported);
    for leak in [
        "classified-host.example",
        "classified-note",
        "do-not-leak-body",
        "Secret Chart",
    ] {
        assert!(
            !shown_text.contains(leak),
            "show leaked {leak}: {shown_text}"
        );
        assert!(!svg.contains(leak), "export leaked {leak}: {svg}");
    }
}
