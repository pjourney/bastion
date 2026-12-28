//! Promote statically extracted binary IOCs into a case with EXT provenance.

use color_eyre::eyre::{Result, bail};
use rusqlite::params;
use uuid::Uuid;

use super::audit::append_audit_on;
use super::graph::{upsert_entity, upsert_relationship};
use super::rows::{id, json, ts};
use super::{Store, touch_investigation};
use crate::model::{
    AuditKind, BinaryPromoteReport, BinaryPromoteRequest, BinaryPromotedEntity, Confidence,
    EntityKey, Fields, Marking, OBJECT_MARKING_FIELD, Provenance, now, validate_binary_promote,
};

impl Store {
    /// Promotes selected binary IOCs and links them to the artifact SHA-256.
    ///
    /// New entities are written with [`Provenance::External`]. Existing entities
    /// keep their stored provenance. The case marking is stamped on promoted
    /// objects, and one hash-chained audit row records the binary SHA-256.
    pub fn promote_binary_iocs(
        &mut self,
        investigation_id: Uuid,
        request: &BinaryPromoteRequest,
        marking: Marking,
    ) -> Result<BinaryPromoteReport> {
        let items =
            validate_binary_promote(request).map_err(|error| color_eyre::eyre::eyre!(error))?;
        self.assert_can_mutate(investigation_id)?;
        let investigation = self.require_investigation(&investigation_id.to_string())?;
        let stamp = if marking == Marking::Unmarked {
            investigation.marking
        } else {
            marking
        };
        let sha = request.binary_sha256.trim().to_ascii_lowercase();
        let identity = self.identity().clone();
        let transaction = self.connection_mut().transaction()?;
        let file_key = EntityKey::new(crate::model::EntityKind::File, &sha);
        let (file_id, file_created) = upsert_entity(
            &transaction,
            investigation_id,
            &file_key,
            Provenance::External,
            Some("binary sha256"),
        )?;
        stamp_marking(&transaction, file_id, stamp)?;
        let mut promoted = Vec::new();
        let mut target_ids = vec![file_id];
        let file_provenance = entity_provenance(&transaction, file_id)?;
        promoted.push(BinaryPromotedEntity {
            entity_id: file_id.to_string(),
            kind: "file".to_string(),
            value: sha.clone(),
            provenance: file_provenance,
            created: file_created,
        });
        for item in items {
            if item.kind == "sha256" {
                continue;
            }
            let key = EntityKey::new(item.entity_kind.clone(), &item.value);
            let (entity_id, created) = upsert_entity(
                &transaction,
                investigation_id,
                &key,
                Provenance::External,
                None,
            )?;
            stamp_marking(&transaction, entity_id, stamp)?;
            if entity_id != file_id {
                upsert_relationship(
                    &transaction,
                    investigation_id,
                    entity_id,
                    "extracted_from",
                    file_id,
                    Provenance::External,
                    Confidence::High,
                )?;
            }
            target_ids.push(entity_id);
            promoted.push(BinaryPromotedEntity {
                entity_id: entity_id.to_string(),
                kind: item.entity_kind.as_str().to_string(),
                value: item.value,
                provenance: entity_provenance(&transaction, entity_id)?,
                created,
            });
        }
        let mut details = Fields::new();
        details.push("binary_sha256", &sha);
        details.push("provenance", "EXT");
        details.push("marking", stamp.as_str());
        details.push("promoted_count", promoted.len().to_string());
        let audit = append_audit_on(
            &transaction,
            investigation_id,
            &identity,
            AuditKind::BinaryIocPromoted,
            "Binary IOCs promoted with EXT provenance",
            details,
            target_ids,
        )?;
        touch_investigation(&transaction, investigation_id)?;
        transaction.commit()?;
        Ok(BinaryPromoteReport {
            binary_sha256: sha,
            provenance: "EXT".to_string(),
            marking: stamp.as_str().to_string(),
            promoted,
            audit_hash: audit.hash,
        })
    }
}

fn stamp_marking(
    connection: &rusqlite::Connection,
    entity_id: Uuid,
    marking: Marking,
) -> Result<()> {
    if marking == Marking::Unmarked {
        return Ok(());
    }
    let fields_json: String = connection.query_row(
        "SELECT fields FROM entities WHERE id = ?1",
        params![id(&entity_id)],
        |row| row.get(0),
    )?;
    let mut fields: Fields = serde_json::from_str(&fields_json)?;
    fields.set(OBJECT_MARKING_FIELD, marking.as_str());
    connection.execute(
        "UPDATE entities SET fields = ?2, updated_at = ?3 WHERE id = ?1",
        params![id(&entity_id), json(&fields), ts(&now())],
    )?;
    Ok(())
}

fn entity_provenance(connection: &rusqlite::Connection, entity_id: Uuid) -> Result<String> {
    let provenance: String = connection.query_row(
        "SELECT provenance FROM entities WHERE id = ?1",
        params![id(&entity_id)],
        |row| row.get(0),
    )?;
    if provenance.is_empty() {
        bail!("promoted entity is missing provenance");
    }
    Ok(provenance)
}
