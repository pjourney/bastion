//! Persistent investigation boards (SQLite V18).

use color_eyre::eyre::{Result, bail, eyre};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use super::Store;
use super::audit::append_audit_on;
use super::rows::{RowExt, id, ts};
use super::touch_investigation;
use crate::model::{
    AuditKind, BoardConnector, BoardConnectorStyle, BoardNode, BoardNodeKind, BoardSnapshot,
    BoardViewport, Fields, InvestigationBoard, MAX_BOARD_LABEL_CHARS, MAX_CONNECTOR_LABEL_CHARS,
    Marking, Provenance, hydrate_board_snapshot, now, plan_board_seed, provenance_for_node_kind,
    validate_board_capacity, validate_confidence, validate_connector_membership,
    validate_finite_coord, validate_group_reference, validate_label, validate_node_kind,
};

/// Input for [`Store::create_board`].
#[derive(Clone, Debug)]
pub struct NewBoard {
    pub investigation_id: Uuid,
    pub title: String,
    pub description: String,
    pub marking: Marking,
    pub viewport: BoardViewport,
}

/// Input for [`Store::add_board_node`].
#[derive(Clone, Debug)]
pub struct NewBoardNode {
    pub board_id: Uuid,
    pub kind: BoardNodeKind,
    pub x: f64,
    pub y: f64,
    pub pinned: bool,
    pub group_id: Option<Uuid>,
}

/// Input for [`Store::connect_board_nodes`].
#[derive(Clone, Debug)]
pub struct NewBoardConnector {
    pub board_id: Uuid,
    pub from_node_id: Uuid,
    pub to_node_id: Uuid,
    pub label: String,
    pub style: BoardConnectorStyle,
    pub confidence: Option<u8>,
}

/// One node in a full-board persist payload.
#[derive(Clone, Debug)]
pub struct ReplaceBoardNode {
    pub id: Option<Uuid>,
    pub kind: BoardNodeKind,
    pub x: f64,
    pub y: f64,
    pub pinned: bool,
    pub group_id: Option<Uuid>,
}

/// One connector in a full-board persist payload.
#[derive(Clone, Debug)]
pub struct ReplaceBoardConnector {
    pub id: Option<Uuid>,
    pub from_node_id: Uuid,
    pub to_node_id: Uuid,
    pub label: String,
    pub style: BoardConnectorStyle,
    pub confidence: Option<u8>,
}

/// Input for [`Store::replace_board`].
#[derive(Clone, Debug)]
pub struct ReplaceBoard {
    pub board_id: Uuid,
    pub investigation_id: Uuid,
    pub title: Option<String>,
    pub description: Option<String>,
    pub marking: Option<Marking>,
    pub viewport: Option<BoardViewport>,
    pub nodes: Vec<ReplaceBoardNode>,
    pub connectors: Vec<ReplaceBoardConnector>,
}

impl Store {
    pub fn create_board(&mut self, input: NewBoard) -> Result<InvestigationBoard> {
        let title = validate_label(&input.title, "board title", MAX_BOARD_LABEL_CHARS)
            .map_err(|error| eyre!(error))?;
        let description = input.description.trim().to_string();
        let viewport = BoardViewport::new(input.viewport.x, input.viewport.y, input.viewport.zoom)
            .map_err(|error| eyre!(error))?;
        self.assert_can_mutate(input.investigation_id)?;
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        let exists: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM investigations WHERE id = ?1",
            params![id(&input.investigation_id)],
            |row| row.get(0),
        )?;
        if exists == 0 {
            bail!("investigation {} does not exist", input.investigation_id);
        }
        let stamp = now();
        let board = InvestigationBoard {
            id: Uuid::new_v4(),
            investigation_id: input.investigation_id,
            title,
            description,
            marking: input.marking,
            created_at: stamp,
            updated_at: stamp,
            viewport,
        };
        insert_board_record(&transaction, &board)?;
        let mut details = Fields::new();
        details.push("title", board.title.clone());
        details.push("marking", board.marking.as_str());
        append_audit_on(
            &transaction,
            board.investigation_id,
            &identity,
            AuditKind::BoardCreated,
            &format!("Created board {}", board.title),
            details,
            vec![board.id],
        )?;
        touch_investigation(&transaction, board.investigation_id)?;
        transaction.commit()?;
        Ok(board)
    }

    pub fn list_boards(&self, investigation_id: Uuid) -> Result<Vec<InvestigationBoard>> {
        let mut boards = list_board_records(self.connection(), investigation_id)?;
        boards.sort_by_key(|board| (board.title.to_ascii_lowercase(), board.id));
        Ok(boards)
    }

    pub fn get_board(&self, board_id: Uuid) -> Result<Option<InvestigationBoard>> {
        Ok(get_board_record(self.connection(), board_id)?)
    }

    pub fn require_board(&self, board_id: Uuid) -> Result<InvestigationBoard> {
        self.get_board(board_id)?
            .ok_or_else(|| eyre!("board {board_id} does not exist"))
    }

    pub fn board_snapshot(
        &self,
        board_id: Uuid,
        max_marking: Option<Marking>,
    ) -> Result<BoardSnapshot> {
        let board = self.require_board(board_id)?;
        let nodes = list_node_records(self.connection(), board_id)?;
        let connectors = list_connector_records(self.connection(), board_id)?;
        let data = self.load_investigation(board.investigation_id)?;
        Ok(hydrate_board_snapshot(
            board,
            nodes,
            connectors,
            &data,
            max_marking,
        ))
    }

    pub fn add_board_node(&mut self, input: NewBoardNode) -> Result<BoardNode> {
        let kind = validate_node_kind(&input.kind).map_err(|error| eyre!(error))?;
        let x = validate_finite_coord(input.x, "x").map_err(|error| eyre!(error))?;
        let y = validate_finite_coord(input.y, "y").map_err(|error| eyre!(error))?;
        let board = self.require_board(input.board_id)?;
        self.assert_can_mutate(board.investigation_id)?;
        let data = self.load_investigation(board.investigation_id)?;
        let provenance = provenance_for_node_kind(&kind, &data).map_err(|error| eyre!(error))?;
        if matches!(kind, BoardNodeKind::Entity { entity_id } if data.entities.iter().all(|entity| entity.id != entity_id))
        {
            bail!("entity is not in this case");
        }
        let existing = list_node_records(self.connection(), board.id)?;
        let node_id = Uuid::new_v4();
        validate_group_reference(node_id, board.id, input.group_id, &existing)
            .map_err(|error| eyre!(error))?;
        let node = BoardNode {
            id: node_id,
            board_id: board.id,
            kind,
            x,
            y,
            pinned: input.pinned,
            group_id: input.group_id,
            provenance,
        };
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        insert_node_record(&transaction, &node)?;
        touch_board(&transaction, board.id)?;
        let mut details = Fields::new();
        details.push("kind", node.kind.type_key());
        details.push("provenance", node.provenance.as_str());
        append_audit_on(
            &transaction,
            board.investigation_id,
            &identity,
            AuditKind::BoardNodeAdded,
            "Added board node",
            details,
            vec![board.id, node.id],
        )?;
        touch_investigation(&transaction, board.investigation_id)?;
        transaction.commit()?;
        Ok(node)
    }

    pub fn move_board_node(
        &mut self,
        board_id: Uuid,
        node_id: Uuid,
        x: f64,
        y: f64,
    ) -> Result<BoardNode> {
        let x = validate_finite_coord(x, "x").map_err(|error| eyre!(error))?;
        let y = validate_finite_coord(y, "y").map_err(|error| eyre!(error))?;
        let board = self.require_board(board_id)?;
        self.assert_can_mutate(board.investigation_id)?;
        let mut node = get_node_record(self.connection(), node_id)?
            .ok_or_else(|| eyre!("node {node_id} does not exist"))?;
        if node.board_id != board.id {
            bail!("node {node_id} does not belong to board {board_id}");
        }
        node.x = x;
        node.y = y;
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        transaction.execute(
            "UPDATE board_nodes SET x = ?2, y = ?3 WHERE id = ?1 AND board_id = ?4",
            params![id(&node.id), node.x, node.y, id(&board.id)],
        )?;
        touch_board(&transaction, board.id)?;
        let mut details = Fields::new();
        details.push("x", node.x.to_string());
        details.push("y", node.y.to_string());
        append_audit_on(
            &transaction,
            board.investigation_id,
            &identity,
            AuditKind::BoardNodeMoved,
            "Moved board node",
            details,
            vec![board.id, node.id],
        )?;
        touch_investigation(&transaction, board.investigation_id)?;
        transaction.commit()?;
        Ok(node)
    }

    pub fn connect_board_nodes(&mut self, input: NewBoardConnector) -> Result<BoardConnector> {
        let label = if input.label.trim().is_empty() {
            String::new()
        } else {
            validate_label(&input.label, "connector label", MAX_CONNECTOR_LABEL_CHARS)
                .map_err(|error| eyre!(error))?
        };
        let confidence = validate_confidence(input.confidence).map_err(|error| eyre!(error))?;
        let board = self.require_board(input.board_id)?;
        self.assert_can_mutate(board.investigation_id)?;
        let nodes = list_node_records(self.connection(), board.id)?;
        validate_connector_membership(board.id, input.from_node_id, input.to_node_id, &nodes)
            .map_err(|error| eyre!(error))?;
        let connector = BoardConnector {
            id: Uuid::new_v4(),
            board_id: board.id,
            from_node_id: input.from_node_id,
            to_node_id: input.to_node_id,
            label,
            style: input.style,
            provenance: Provenance::Analyst,
            confidence,
        };
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        insert_connector_record(&transaction, &connector)?;
        touch_board(&transaction, board.id)?;
        let mut details = Fields::new();
        details.push("style", connector.style.as_str());
        details.push("provenance", connector.provenance.as_str());
        append_audit_on(
            &transaction,
            board.investigation_id,
            &identity,
            AuditKind::BoardConnectorCreated,
            "Connected board nodes",
            details,
            vec![board.id, connector.id],
        )?;
        touch_investigation(&transaction, board.investigation_id)?;
        transaction.commit()?;
        Ok(connector)
    }

    pub fn delete_board(&mut self, board_id: Uuid) -> Result<bool> {
        let Some(board) = self.get_board(board_id)? else {
            return Ok(false);
        };
        self.assert_can_mutate(board.investigation_id)?;
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        let deleted = transaction.execute(
            "DELETE FROM investigation_boards WHERE id = ?1",
            params![id(&board.id)],
        )?;
        if deleted > 0 {
            let mut details = Fields::new();
            details.push("title", board.title.clone());
            append_audit_on(
                &transaction,
                board.investigation_id,
                &identity,
                AuditKind::BoardDeleted,
                &format!("Deleted board {}", board.title),
                details,
                vec![board.id],
            )?;
            touch_investigation(&transaction, board.investigation_id)?;
        }
        transaction.commit()?;
        Ok(deleted > 0)
    }

    /// Idempotently replaces board metadata, nodes, and connectors in one transaction.
    pub fn replace_board(&mut self, input: ReplaceBoard) -> Result<BoardSnapshot> {
        validate_board_capacity(input.nodes.len(), input.connectors.len())
            .map_err(|error| eyre!(error))?;
        let mut board = self.require_board(input.board_id)?;
        if board.investigation_id != input.investigation_id {
            bail!("board {} does not belong to this case", input.board_id);
        }
        self.assert_can_mutate(board.investigation_id)?;
        if let Some(title) = input.title.as_deref() {
            board.title = validate_label(title, "board title", MAX_BOARD_LABEL_CHARS)
                .map_err(|error| eyre!(error))?;
        }
        if let Some(description) = input.description {
            board.description = description.trim().to_string();
        }
        if let Some(marking) = input.marking {
            board.marking = marking;
        }
        if let Some(viewport) = input.viewport {
            board.viewport = BoardViewport::new(viewport.x, viewport.y, viewport.zoom)
                .map_err(|error| eyre!(error))?;
        }
        let data = self.load_investigation(board.investigation_id)?;
        let mut nodes = Vec::with_capacity(input.nodes.len());
        let mut seen_ids = std::collections::HashSet::new();
        for item in input.nodes {
            let kind = validate_node_kind(&item.kind).map_err(|error| eyre!(error))?;
            let x = validate_finite_coord(item.x, "x").map_err(|error| eyre!(error))?;
            let y = validate_finite_coord(item.y, "y").map_err(|error| eyre!(error))?;
            let provenance =
                provenance_for_node_kind(&kind, &data).map_err(|error| eyre!(error))?;
            let node_id = item.id.unwrap_or_else(Uuid::new_v4);
            if node_id.is_nil() {
                bail!("node id must not be nil");
            }
            if !seen_ids.insert(node_id) {
                bail!("duplicate node id {node_id}");
            }
            nodes.push(BoardNode {
                id: node_id,
                board_id: board.id,
                kind,
                x,
                y,
                pinned: item.pinned,
                group_id: item.group_id,
                provenance,
            });
        }
        for node in &nodes {
            validate_group_reference(node.id, board.id, node.group_id, &nodes)
                .map_err(|error| eyre!(error))?;
        }
        let mut connectors = Vec::with_capacity(input.connectors.len());
        let mut seen_connectors = std::collections::HashSet::new();
        for item in input.connectors {
            let label = if item.label.trim().is_empty() {
                String::new()
            } else {
                validate_label(&item.label, "connector label", MAX_CONNECTOR_LABEL_CHARS)
                    .map_err(|error| eyre!(error))?
            };
            let confidence = validate_confidence(item.confidence).map_err(|error| eyre!(error))?;
            validate_connector_membership(board.id, item.from_node_id, item.to_node_id, &nodes)
                .map_err(|error| eyre!(error))?;
            let connector_id = item.id.unwrap_or_else(Uuid::new_v4);
            if connector_id.is_nil() {
                bail!("connector id must not be nil");
            }
            if !seen_connectors.insert(connector_id) {
                bail!("duplicate connector id {connector_id}");
            }
            connectors.push(BoardConnector {
                id: connector_id,
                board_id: board.id,
                from_node_id: item.from_node_id,
                to_node_id: item.to_node_id,
                label,
                style: item.style,
                provenance: Provenance::Analyst,
                confidence,
            });
        }
        nodes.sort_by_key(|node| node.id);
        connectors.sort_by_key(|connector| connector.id);
        board.updated_at = now();
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        transaction.execute(
            "UPDATE investigation_boards
             SET title = ?2, description = ?3, marking = ?4,
                 viewport_x = ?5, viewport_y = ?6, viewport_zoom = ?7, updated_at = ?8
             WHERE id = ?1",
            params![
                id(&board.id),
                board.title,
                board.description,
                board.marking.as_str(),
                board.viewport.x,
                board.viewport.y,
                board.viewport.zoom,
                ts(&board.updated_at),
            ],
        )?;
        transaction.execute(
            "DELETE FROM board_connectors WHERE board_id = ?1",
            params![id(&board.id)],
        )?;
        transaction.execute(
            "DELETE FROM board_nodes WHERE board_id = ?1",
            params![id(&board.id)],
        )?;
        for node in &nodes {
            insert_node_record(&transaction, node)?;
        }
        for connector in &connectors {
            insert_connector_record(&transaction, connector)?;
        }
        let mut details = Fields::new();
        details.push("nodes", nodes.len().to_string());
        details.push("connectors", connectors.len().to_string());
        append_audit_on(
            &transaction,
            board.investigation_id,
            &identity,
            AuditKind::BoardUpdated,
            &format!("Updated board {}", board.title),
            details,
            vec![board.id],
        )?;
        touch_investigation(&transaction, board.investigation_id)?;
        transaction.commit()?;
        self.board_snapshot(board.id, None)
    }

    /// Seeds an empty board with the case's top entities and intra-set relationships.
    ///
    /// Non-empty boards are left unchanged and the current snapshot is returned.
    pub fn seed_board(&mut self, investigation_id: Uuid, board_id: Uuid) -> Result<BoardSnapshot> {
        let board = self.require_board(board_id)?;
        if board.investigation_id != investigation_id {
            bail!("board {board_id} does not belong to this case");
        }
        let existing = list_node_records(self.connection(), board.id)?;
        if !existing.is_empty() {
            return self.board_snapshot(board.id, None);
        }
        self.assert_can_mutate(board.investigation_id)?;
        let data = self.load_investigation(board.investigation_id)?;
        let plan = plan_board_seed(board.id, &data);
        let nodes: Vec<ReplaceBoardNode> = plan
            .nodes
            .into_iter()
            .map(|node| ReplaceBoardNode {
                id: Some(node.id),
                kind: node.kind,
                x: node.x,
                y: node.y,
                pinned: node.pinned,
                group_id: None,
            })
            .collect();
        let connectors: Vec<ReplaceBoardConnector> = plan
            .connectors
            .into_iter()
            .map(|connector| ReplaceBoardConnector {
                id: Some(connector.id),
                from_node_id: connector.from_node_id,
                to_node_id: connector.to_node_id,
                label: connector.label,
                style: connector.style,
                confidence: None,
            })
            .collect();
        self.replace_board(ReplaceBoard {
            board_id: board.id,
            investigation_id,
            title: None,
            description: None,
            marking: None,
            viewport: None,
            nodes,
            connectors,
        })
    }
}

fn insert_board_record(
    connection: &Connection,
    board: &InvestigationBoard,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO investigation_boards (
            id, investigation_id, title, description, marking,
            viewport_x, viewport_y, viewport_zoom, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            id(&board.id),
            id(&board.investigation_id),
            board.title,
            board.description,
            board.marking.as_str(),
            board.viewport.x,
            board.viewport.y,
            board.viewport.zoom,
            ts(&board.created_at),
            ts(&board.updated_at),
        ],
    )?;
    Ok(())
}

fn insert_node_record(connection: &Connection, node: &BoardNode) -> rusqlite::Result<()> {
    let payload = node_payload(node);
    connection.execute(
        "INSERT INTO board_nodes (
            id, board_id, kind, ref_id, title, body, width, height, color,
            x, y, pinned, group_id, provenance
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            id(&node.id),
            id(&node.board_id),
            node.kind.type_key(),
            payload.ref_id,
            payload.title,
            payload.body,
            payload.width,
            payload.height,
            payload.color,
            node.x,
            node.y,
            if node.pinned { 1 } else { 0 },
            node.group_id.map(|value| value.to_string()),
            node.provenance.as_str(),
        ],
    )?;
    Ok(())
}

fn insert_connector_record(
    connection: &Connection,
    connector: &BoardConnector,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO board_connectors (
            id, board_id, from_node_id, to_node_id, label, style, provenance, confidence
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            id(&connector.id),
            id(&connector.board_id),
            id(&connector.from_node_id),
            id(&connector.to_node_id),
            connector.label,
            connector.style.as_str(),
            connector.provenance.as_str(),
            connector.confidence.map(i64::from),
        ],
    )?;
    Ok(())
}

fn touch_board(connection: &Connection, board_id: Uuid) -> rusqlite::Result<()> {
    connection.execute(
        "UPDATE investigation_boards SET updated_at = ?2 WHERE id = ?1",
        params![id(&board_id), ts(&now())],
    )?;
    Ok(())
}

fn list_board_records(
    connection: &Connection,
    investigation_id: Uuid,
) -> rusqlite::Result<Vec<InvestigationBoard>> {
    let mut statement = connection.prepare(
        "SELECT id, investigation_id, title, description, marking,
                viewport_x, viewport_y, viewport_zoom, created_at, updated_at
         FROM investigation_boards WHERE investigation_id = ?1
         ORDER BY title COLLATE NOCASE, id",
    )?;
    let rows = statement.query_map(params![id(&investigation_id)], map_board)?;
    rows.collect()
}

fn get_board_record(
    connection: &Connection,
    board_id: Uuid,
) -> rusqlite::Result<Option<InvestigationBoard>> {
    connection
        .query_row(
            "SELECT id, investigation_id, title, description, marking,
                    viewport_x, viewport_y, viewport_zoom, created_at, updated_at
             FROM investigation_boards WHERE id = ?1",
            params![id(&board_id)],
            map_board,
        )
        .optional()
}

fn list_node_records(connection: &Connection, board_id: Uuid) -> rusqlite::Result<Vec<BoardNode>> {
    let mut statement = connection.prepare(
        "SELECT id, board_id, kind, ref_id, title, body, width, height, color,
                x, y, pinned, group_id, provenance
         FROM board_nodes WHERE board_id = ?1
         ORDER BY id",
    )?;
    let rows = statement.query_map(params![id(&board_id)], map_node)?;
    rows.collect()
}

fn get_node_record(connection: &Connection, node_id: Uuid) -> rusqlite::Result<Option<BoardNode>> {
    connection
        .query_row(
            "SELECT id, board_id, kind, ref_id, title, body, width, height, color,
                    x, y, pinned, group_id, provenance
             FROM board_nodes WHERE id = ?1",
            params![id(&node_id)],
            map_node,
        )
        .optional()
}

fn list_connector_records(
    connection: &Connection,
    board_id: Uuid,
) -> rusqlite::Result<Vec<BoardConnector>> {
    let mut statement = connection.prepare(
        "SELECT id, board_id, from_node_id, to_node_id, label, style, provenance, confidence
         FROM board_connectors WHERE board_id = ?1
         ORDER BY id",
    )?;
    let rows = statement.query_map(params![id(&board_id)], map_connector)?;
    rows.collect()
}

fn map_board(row: &rusqlite::Row<'_>) -> rusqlite::Result<InvestigationBoard> {
    let marking_raw: String = row.get(4)?;
    let marking = Marking::parse(&marking_raw).map_err(|error| conversion_error(4, error))?;
    let viewport = BoardViewport::new(row.get(5)?, row.get(6)?, row.get(7)?)
        .map_err(|error| conversion_error(7, error))?;
    Ok(InvestigationBoard {
        id: row.uuid(0)?,
        investigation_id: row.uuid(1)?,
        title: row.get(2)?,
        description: row.get(3)?,
        marking,
        viewport,
        created_at: row.timestamp(8)?,
        updated_at: row.timestamp(9)?,
    })
}

fn map_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<BoardNode> {
    let kind_key: String = row.get(2)?;
    let ref_id: Option<String> = row.get(3)?;
    let title: String = row.get(4)?;
    let body: String = row.get(5)?;
    let width: Option<f64> = row.get(6)?;
    let height: Option<f64> = row.get(7)?;
    let color: Option<String> = row.get(8)?;
    let kind = parse_stored_kind(
        &kind_key,
        ref_id.as_deref(),
        &title,
        &body,
        width,
        height,
        color,
    )?;
    let x: f64 = row.get(9)?;
    let y: f64 = row.get(10)?;
    if !x.is_finite() || !y.is_finite() {
        return Err(conversion_error(
            9,
            std::io::Error::other("board node coordinates must be finite"),
        ));
    }
    let pinned: i64 = row.get(11)?;
    let group_raw: Option<String> = row.get(12)?;
    let group_id = match group_raw {
        Some(value) if !value.is_empty() => {
            Some(Uuid::parse_str(&value).map_err(|error| conversion_error(12, error))?)
        }
        _ => None,
    };
    let provenance = row.provenance(13)?;
    Ok(BoardNode {
        id: row.uuid(0)?,
        board_id: row.uuid(1)?,
        kind,
        x,
        y,
        pinned: pinned != 0,
        group_id,
        provenance,
    })
}

fn map_connector(row: &rusqlite::Row<'_>) -> rusqlite::Result<BoardConnector> {
    let style_raw: String = row.get(5)?;
    let style =
        BoardConnectorStyle::parse(&style_raw).map_err(|error| conversion_error(5, error))?;
    let confidence_raw: Option<i64> = row.get(7)?;
    let confidence = match confidence_raw {
        Some(value) if (0..=100).contains(&value) => Some(value as u8),
        Some(value) => {
            return Err(conversion_error(
                7,
                std::io::Error::other(format!("invalid connector confidence {value}")),
            ));
        }
        None => None,
    };
    Ok(BoardConnector {
        id: row.uuid(0)?,
        board_id: row.uuid(1)?,
        from_node_id: row.uuid(2)?,
        to_node_id: row.uuid(3)?,
        label: row.get(4)?,
        style,
        provenance: row.provenance(6)?,
        confidence,
    })
}

fn parse_stored_kind(
    kind_key: &str,
    ref_id: Option<&str>,
    title: &str,
    body: &str,
    width: Option<f64>,
    height: Option<f64>,
    color: Option<String>,
) -> rusqlite::Result<BoardNodeKind> {
    match kind_key {
        "entity" => Ok(BoardNodeKind::Entity {
            entity_id: parse_ref_id(ref_id, 3)?,
        }),
        "finding" => Ok(BoardNodeKind::Finding {
            finding_id: parse_ref_id(ref_id, 3)?,
        }),
        "source" => Ok(BoardNodeKind::Source {
            source_id: parse_ref_id(ref_id, 3)?,
        }),
        "sticky_note" => Ok(BoardNodeKind::StickyNote {
            title: title.to_string(),
            body: body.to_string(),
        }),
        "group_frame" => {
            let width = width.ok_or_else(|| {
                conversion_error(6, std::io::Error::other("group frame missing width"))
            })?;
            let height = height.ok_or_else(|| {
                conversion_error(7, std::io::Error::other("group frame missing height"))
            })?;
            if !width.is_finite() || !height.is_finite() || width <= 0.0 || height <= 0.0 {
                return Err(conversion_error(
                    6,
                    std::io::Error::other("group frame size must be finite and positive"),
                ));
            }
            Ok(BoardNodeKind::GroupFrame {
                label: title.to_string(),
                width,
                height,
                color: color.unwrap_or_else(|| crate::model::DEFAULT_GROUP_COLOR.to_string()),
            })
        }
        other => Err(conversion_error(
            2,
            std::io::Error::other(format!("unknown board node kind {other:?}")),
        )),
    }
}

fn parse_ref_id(ref_id: Option<&str>, index: usize) -> rusqlite::Result<Uuid> {
    let raw = ref_id.ok_or_else(|| {
        conversion_error(
            index,
            std::io::Error::other("referenced node missing ref_id"),
        )
    })?;
    Uuid::parse_str(raw).map_err(|error| conversion_error(index, error))
}

struct NodePayload {
    ref_id: Option<String>,
    title: String,
    body: String,
    width: Option<f64>,
    height: Option<f64>,
    color: Option<String>,
}

fn node_payload(node: &BoardNode) -> NodePayload {
    match &node.kind {
        BoardNodeKind::Entity { entity_id } => NodePayload {
            ref_id: Some(entity_id.to_string()),
            title: String::new(),
            body: String::new(),
            width: None,
            height: None,
            color: None,
        },
        BoardNodeKind::Finding { finding_id } => NodePayload {
            ref_id: Some(finding_id.to_string()),
            title: String::new(),
            body: String::new(),
            width: None,
            height: None,
            color: None,
        },
        BoardNodeKind::Source { source_id } => NodePayload {
            ref_id: Some(source_id.to_string()),
            title: String::new(),
            body: String::new(),
            width: None,
            height: None,
            color: None,
        },
        BoardNodeKind::StickyNote { title, body } => NodePayload {
            ref_id: None,
            title: title.clone(),
            body: body.clone(),
            width: None,
            height: None,
            color: None,
        },
        BoardNodeKind::GroupFrame {
            label,
            width,
            height,
            color,
        } => NodePayload {
            ref_id: None,
            title: label.clone(),
            body: String::new(),
            width: Some(*width),
            height: Some(*height),
            color: Some(color.clone()),
        },
    }
}

fn conversion_error(
    index: usize,
    error: impl std::error::Error + Send + Sync + 'static,
) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, Box::new(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Confidence, EntityKind, Marking, NewSource, Provenance, SourceKind, validate_finite_coord,
        validate_positive_zoom,
    };
    use crate::storage::NewFinding;

    fn store_with_case() -> (Store, crate::model::Investigation) {
        let store = Store::open_in_memory().expect("store");
        let investigation = store
            .create_investigation("Board Store", "")
            .expect("investigation");
        (store, investigation)
    }

    #[test]
    fn board_crud_audits_writes_and_rejects_illegal_state() {
        let (mut store, investigation) = store_with_case();
        let board = store
            .create_board(NewBoard {
                investigation_id: investigation.id,
                title: "Chart".into(),
                description: "notes".into(),
                marking: Marking::TlpGreen,
                viewport: BoardViewport::default(),
            })
            .expect("create");
        assert_eq!(store.list_boards(investigation.id).expect("list").len(), 1);

        let entity_id = store
            .add_entity(
                investigation.id,
                EntityKind::Domain,
                "example.com",
                Provenance::Collected,
                None,
            )
            .expect("entity");
        let finding = store
            .create_finding(NewFinding {
                investigation_id: investigation.id,
                page_id: None,
                title: "AI claim".into(),
                details: "inferred".into(),
                confidence: Confidence::Low,
                provenance: Provenance::Agent,
                source_ids: Vec::new(),
            })
            .expect("finding");

        let entity_node = store
            .add_board_node(NewBoardNode {
                board_id: board.id,
                kind: BoardNodeKind::Entity { entity_id },
                x: 10.0,
                y: 20.0,
                pinned: false,
                group_id: None,
            })
            .expect("entity node");
        assert_eq!(entity_node.provenance, Provenance::Collected);

        let finding_node = store
            .add_board_node(NewBoardNode {
                board_id: board.id,
                kind: BoardNodeKind::Finding {
                    finding_id: finding.id,
                },
                x: 40.0,
                y: 20.0,
                pinned: true,
                group_id: None,
            })
            .expect("finding node");
        assert_eq!(finding_node.provenance, Provenance::Agent);

        let note = store
            .add_board_node(NewBoardNode {
                board_id: board.id,
                kind: BoardNodeKind::StickyNote {
                    title: "Lead".into(),
                    body: "follow up".into(),
                },
                x: 80.0,
                y: 20.0,
                pinned: false,
                group_id: None,
            })
            .expect("note");
        assert_eq!(note.provenance, Provenance::Analyst);

        let moved = store
            .move_board_node(board.id, note.id, 90.0, 30.0)
            .expect("move");
        assert_eq!(moved.x, 90.0);

        let connector = store
            .connect_board_nodes(NewBoardConnector {
                board_id: board.id,
                from_node_id: entity_node.id,
                to_node_id: finding_node.id,
                label: "supports".into(),
                style: BoardConnectorStyle::Supports,
                confidence: Some(70),
            })
            .expect("connect");
        assert_eq!(connector.provenance, Provenance::Analyst);

        let self_loop = store.connect_board_nodes(NewBoardConnector {
            board_id: board.id,
            from_node_id: note.id,
            to_node_id: note.id,
            label: "loop".into(),
            style: BoardConnectorStyle::Solid,
            confidence: None,
        });
        assert!(self_loop.is_err());

        let nan = store.add_board_node(NewBoardNode {
            board_id: board.id,
            kind: BoardNodeKind::StickyNote {
                title: "bad".into(),
                body: String::new(),
            },
            x: f64::NAN,
            y: 0.0,
            pinned: false,
            group_id: None,
        });
        assert!(nan.is_err());
        assert!(validate_finite_coord(f64::NAN, "x").is_err());

        let other = store
            .create_board(NewBoard {
                investigation_id: investigation.id,
                title: "Other".into(),
                description: String::new(),
                marking: Marking::Unmarked,
                viewport: BoardViewport::default(),
            })
            .expect("other board");
        let foreign = store
            .add_board_node(NewBoardNode {
                board_id: other.id,
                kind: BoardNodeKind::StickyNote {
                    title: "foreign".into(),
                    body: String::new(),
                },
                x: 0.0,
                y: 0.0,
                pinned: false,
                group_id: None,
            })
            .expect("foreign node");
        let cross = store.connect_board_nodes(NewBoardConnector {
            board_id: board.id,
            from_node_id: entity_node.id,
            to_node_id: foreign.id,
            label: "cross".into(),
            style: BoardConnectorStyle::Dashed,
            confidence: None,
        });
        assert!(cross.is_err());

        let snapshot = store.board_snapshot(board.id, None).expect("snapshot");
        assert_eq!(snapshot.nodes.len(), 3);
        assert_eq!(snapshot.connectors.len(), 1);
        let data = store.load_investigation(investigation.id).expect("load");
        assert!(
            data.audit
                .iter()
                .any(|entry| entry.kind == AuditKind::BoardCreated)
        );
        assert!(
            data.audit
                .iter()
                .any(|entry| entry.kind == AuditKind::BoardNodeAdded)
        );
        assert!(
            data.audit
                .iter()
                .any(|entry| entry.kind == AuditKind::BoardConnectorCreated)
        );

        assert!(store.delete_board(board.id).expect("delete"));
        assert!(store.get_board(board.id).expect("gone").is_none());
        let data = store.load_investigation(investigation.id).expect("load");
        assert!(
            data.audit
                .iter()
                .any(|entry| entry.kind == AuditKind::BoardDeleted)
        );
    }

    #[test]
    fn show_and_export_redact_above_ceiling_without_leaking() {
        let (mut store, investigation) = store_with_case();
        store
            .set_marking(investigation.id, Marking::TlpRed)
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
            .update_entity(entity_id, "Classified Host", "secret notes")
            .expect("label");
        let board = store
            .create_board(NewBoard {
                investigation_id: investigation.id,
                title: "Secret Chart".into(),
                description: "classified description".into(),
                marking: Marking::TlpRed,
                viewport: BoardViewport::default(),
            })
            .expect("board");
        store
            .add_board_node(NewBoardNode {
                board_id: board.id,
                kind: BoardNodeKind::Entity { entity_id },
                x: 0.0,
                y: 0.0,
                pinned: false,
                group_id: None,
            })
            .expect("node");
        store
            .add_board_node(NewBoardNode {
                board_id: board.id,
                kind: BoardNodeKind::StickyNote {
                    title: "classified-note".into(),
                    body: "do-not-leak-body".into(),
                },
                x: 40.0,
                y: 0.0,
                pinned: false,
                group_id: None,
            })
            .expect("note");
        let snapshot = store
            .board_snapshot(board.id, Some(Marking::TlpGreen))
            .expect("redacted");
        let json = snapshot.to_json().expect("json");
        let svg = snapshot.to_svg();
        for leak in [
            "classified-host.example",
            "Classified Host",
            "classified-note",
            "do-not-leak-body",
            "Secret Chart",
            "classified description",
        ] {
            assert!(!json.contains(leak), "json leaked {leak}");
            assert!(!svg.contains(leak), "svg leaked {leak}");
        }
    }

    #[test]
    fn source_node_round_trip() {
        let (mut store, investigation) = store_with_case();
        let source = store
            .add_source(crate::storage::NewSourceRecord {
                investigation_id: investigation.id,
                page_id: None,
                job_id: None,
                source: NewSource::external(SourceKind::Manual, "analyst", "Interview notes"),
            })
            .expect("source");
        let board = store
            .create_board(NewBoard {
                investigation_id: investigation.id,
                title: "Sources".into(),
                description: String::new(),
                marking: Marking::Unmarked,
                viewport: BoardViewport::default(),
            })
            .expect("board");
        let node = store
            .add_board_node(NewBoardNode {
                board_id: board.id,
                kind: BoardNodeKind::Source {
                    source_id: source.id,
                },
                x: 1.0,
                y: 2.0,
                pinned: false,
                group_id: None,
            })
            .expect("node");
        assert_eq!(node.provenance, Provenance::External);
        let snapshot = store.board_snapshot(board.id, None).expect("show");
        assert_eq!(snapshot.nodes[0].title, "Interview notes");
    }

    #[test]
    fn rejects_non_positive_zoom_on_create() {
        let (mut store, investigation) = store_with_case();
        let error = store
            .create_board(NewBoard {
                investigation_id: investigation.id,
                title: "Bad zoom".into(),
                description: String::new(),
                marking: Marking::Unmarked,
                viewport: BoardViewport {
                    x: 0.0,
                    y: 0.0,
                    zoom: 0.0,
                },
            })
            .expect_err("zoom");
        assert!(error.to_string().contains("zoom"));
        assert!(validate_positive_zoom(-0.1).is_err());
    }

    #[test]
    fn replace_and_seed_are_idempotent_and_survive_reload() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("boards.sqlite3");
        let investigation_id;
        let board_id;
        let entity_id;
        {
            let mut store = Store::open(&path).expect("store");
            let investigation = store
                .create_investigation("Board Persist", "")
                .expect("investigation");
            investigation_id = investigation.id;
            entity_id = store
                .add_entity(
                    investigation.id,
                    EntityKind::Domain,
                    "persist.example",
                    Provenance::Collected,
                    None,
                )
                .expect("entity");
            store
                .add_entity(
                    investigation.id,
                    EntityKind::Ip,
                    "192.0.2.10",
                    Provenance::Collected,
                    None,
                )
                .expect("ip");
            let board = store
                .create_board(NewBoard {
                    investigation_id: investigation.id,
                    title: "Persist".into(),
                    description: String::new(),
                    marking: Marking::Unmarked,
                    viewport: BoardViewport::default(),
                })
                .expect("board");
            board_id = board.id;
            let seeded = store.seed_board(investigation.id, board.id).expect("seed");
            assert!(!seeded.nodes.is_empty());
            let again = store
                .seed_board(investigation.id, board.id)
                .expect("seed again");
            assert_eq!(again.nodes.len(), seeded.nodes.len());
            let node_id = seeded.nodes[0].node.id;
            let replaced = store
                .replace_board(ReplaceBoard {
                    board_id: board.id,
                    investigation_id: investigation.id,
                    title: Some("Persist".into()),
                    description: Some("saved".into()),
                    marking: Some(Marking::Unmarked),
                    viewport: Some(BoardViewport {
                        x: 12.0,
                        y: 8.0,
                        zoom: 1.25,
                    }),
                    nodes: vec![
                        ReplaceBoardNode {
                            id: Some(node_id),
                            kind: BoardNodeKind::Entity { entity_id },
                            x: 64.0,
                            y: 48.0,
                            pinned: true,
                            group_id: None,
                        },
                        ReplaceBoardNode {
                            id: Some(Uuid::from_u128(77)),
                            kind: BoardNodeKind::StickyNote {
                                title: "Lead".into(),
                                body: "follow up".into(),
                            },
                            x: 280.0,
                            y: 48.0,
                            pinned: false,
                            group_id: None,
                        },
                    ],
                    connectors: vec![ReplaceBoardConnector {
                        id: Some(Uuid::from_u128(88)),
                        from_node_id: node_id,
                        to_node_id: Uuid::from_u128(77),
                        label: "see note".into(),
                        style: BoardConnectorStyle::Dashed,
                        confidence: Some(60),
                    }],
                })
                .expect("replace");
            assert_eq!(replaced.nodes.len(), 2);
            assert_eq!(replaced.connectors.len(), 1);
            let repeated = store
                .replace_board(ReplaceBoard {
                    board_id: board.id,
                    investigation_id: investigation.id,
                    title: Some("Persist".into()),
                    description: Some("saved".into()),
                    marking: Some(Marking::Unmarked),
                    viewport: Some(BoardViewport {
                        x: 12.0,
                        y: 8.0,
                        zoom: 1.25,
                    }),
                    nodes: vec![
                        ReplaceBoardNode {
                            id: Some(node_id),
                            kind: BoardNodeKind::Entity { entity_id },
                            x: 64.0,
                            y: 48.0,
                            pinned: true,
                            group_id: None,
                        },
                        ReplaceBoardNode {
                            id: Some(Uuid::from_u128(77)),
                            kind: BoardNodeKind::StickyNote {
                                title: "Lead".into(),
                                body: "follow up".into(),
                            },
                            x: 280.0,
                            y: 48.0,
                            pinned: false,
                            group_id: None,
                        },
                    ],
                    connectors: vec![ReplaceBoardConnector {
                        id: Some(Uuid::from_u128(88)),
                        from_node_id: node_id,
                        to_node_id: Uuid::from_u128(77),
                        label: "see note".into(),
                        style: BoardConnectorStyle::Dashed,
                        confidence: Some(60),
                    }],
                })
                .expect("replace again");
            assert_eq!(repeated.nodes.len(), 2);
            assert_eq!(repeated.nodes[0].node.x, replaced.nodes[0].node.x);
        }
        let store = Store::open(&path).expect("reopen");
        let snapshot = store.board_snapshot(board_id, None).expect("snapshot");
        assert_eq!(snapshot.board.investigation_id, investigation_id);
        assert_eq!(snapshot.board.description, "saved");
        assert_eq!(snapshot.board.viewport.zoom, 1.25);
        assert_eq!(snapshot.nodes.len(), 2);
        assert_eq!(snapshot.connectors.len(), 1);
        let data = store.load_investigation(investigation_id).expect("load");
        assert!(
            data.audit
                .iter()
                .any(|entry| entry.kind == AuditKind::BoardUpdated)
        );
    }
}
