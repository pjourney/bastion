//! Key assumptions and warning indicators (SQLite V19).

use color_eyre::eyre::{Result, bail, eyre};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use super::Store;
use super::audit::append_audit_on;
use super::rows::{RowExt, id, ts};
use super::touch_investigation;
use crate::model::{
    AssumptionSensitivity, AssumptionStatus, AuditKind, Fields, IndicatorDirection, IndicatorRule,
    IndicatorSeverity, KeyAssumption, Marking, Provenance, TradecraftListing, TradecraftReport,
    WarningIndicator, evaluate_indicators, list_tradecraft, now, parse_indicator_rule_json,
    tradecraft_provenance, validate_assumption_confidence, validate_assumption_rationale,
    validate_assumption_statement, validate_indicator_description, validate_indicator_title,
};

/// Input for [`Store::create_key_assumption`].
#[derive(Clone, Debug)]
pub struct NewKeyAssumption {
    pub investigation_id: Uuid,
    pub statement: String,
    pub rationale: String,
    pub sensitivity: AssumptionSensitivity,
    pub confidence: u8,
    pub status: AssumptionStatus,
    pub marking: Marking,
    pub linked_finding_ids: Vec<Uuid>,
    pub linked_entity_ids: Vec<Uuid>,
}

/// Input for [`Store::create_warning_indicator`].
#[derive(Clone, Debug)]
pub struct NewWarningIndicator {
    pub investigation_id: Uuid,
    pub assumption_id: Option<Uuid>,
    pub title: String,
    pub description: String,
    pub severity: IndicatorSeverity,
    pub direction: IndicatorDirection,
    pub rule: IndicatorRule,
    pub marking: Marking,
}

impl Store {
    pub fn create_key_assumption(&mut self, input: NewKeyAssumption) -> Result<KeyAssumption> {
        let statement =
            validate_assumption_statement(&input.statement).map_err(|error| eyre!(error))?;
        let rationale =
            validate_assumption_rationale(&input.rationale).map_err(|error| eyre!(error))?;
        let confidence =
            validate_assumption_confidence(input.confidence).map_err(|error| eyre!(error))?;
        self.assert_can_mutate(input.investigation_id)?;
        self.require_investigation_id(input.investigation_id)?;
        self.assert_linked_records(
            input.investigation_id,
            &input.linked_finding_ids,
            &input.linked_entity_ids,
        )?;
        let identity = self.identity.clone();
        let stamp = now();
        let assumption = KeyAssumption {
            id: Uuid::new_v4(),
            investigation_id: input.investigation_id,
            statement,
            rationale,
            sensitivity: input.sensitivity,
            confidence,
            status: input.status,
            marking: input.marking,
            provenance: tradecraft_provenance(),
            linked_finding_ids: sorted_ids(&input.linked_finding_ids),
            linked_entity_ids: sorted_ids(&input.linked_entity_ids),
            created_at: stamp,
            updated_at: stamp,
        };
        let transaction = self.connection_mut().transaction()?;
        insert_assumption_record(&transaction, &assumption)?;
        replace_assumption_links(&transaction, &assumption)?;
        let mut details = Fields::new();
        details.push("statement", assumption.statement.clone());
        details.push("status", assumption.status.as_str());
        details.push("confidence", assumption.confidence.to_string());
        details.push("marking", assumption.marking.as_str());
        append_audit_on(
            &transaction,
            assumption.investigation_id,
            &identity,
            AuditKind::AssumptionCreated,
            "Created key assumption",
            details,
            vec![assumption.id],
        )?;
        touch_investigation(&transaction, assumption.investigation_id)?;
        transaction.commit()?;
        Ok(assumption)
    }

    pub fn set_assumption_status(
        &mut self,
        assumption_id: Uuid,
        status: AssumptionStatus,
    ) -> Result<KeyAssumption> {
        let mut assumption = self.require_key_assumption(assumption_id)?;
        self.assert_can_mutate(assumption.investigation_id)?;
        assumption.status = status;
        assumption.updated_at = now();
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        transaction.execute(
            "UPDATE key_assumptions SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![
                assumption.status.as_str(),
                ts(&assumption.updated_at),
                id(&assumption.id)
            ],
        )?;
        let mut details = Fields::new();
        details.push("status", assumption.status.as_str());
        append_audit_on(
            &transaction,
            assumption.investigation_id,
            &identity,
            AuditKind::AssumptionUpdated,
            "Updated key assumption status",
            details,
            vec![assumption.id],
        )?;
        touch_investigation(&transaction, assumption.investigation_id)?;
        transaction.commit()?;
        Ok(assumption)
    }

    pub fn delete_key_assumption(&mut self, assumption_id: Uuid) -> Result<bool> {
        let Some(assumption) = self.get_key_assumption(assumption_id)? else {
            return Ok(false);
        };
        self.assert_can_mutate(assumption.investigation_id)?;
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        let deleted = transaction.execute(
            "DELETE FROM key_assumptions WHERE id = ?1",
            params![id(&assumption.id)],
        )?;
        if deleted > 0 {
            let mut details = Fields::new();
            details.push("statement", assumption.statement.clone());
            append_audit_on(
                &transaction,
                assumption.investigation_id,
                &identity,
                AuditKind::AssumptionDeleted,
                "Deleted key assumption",
                details,
                vec![assumption.id],
            )?;
            touch_investigation(&transaction, assumption.investigation_id)?;
        }
        transaction.commit()?;
        Ok(deleted > 0)
    }

    pub fn create_warning_indicator(
        &mut self,
        input: NewWarningIndicator,
    ) -> Result<WarningIndicator> {
        let title = validate_indicator_title(&input.title).map_err(|error| eyre!(error))?;
        let description =
            validate_indicator_description(&input.description).map_err(|error| eyre!(error))?;
        input.rule.validate().map_err(|error| eyre!(error))?;
        self.assert_can_mutate(input.investigation_id)?;
        self.require_investigation_id(input.investigation_id)?;
        if let Some(assumption_id) = input.assumption_id {
            let assumption = self.require_key_assumption(assumption_id)?;
            if assumption.investigation_id != input.investigation_id {
                bail!("assumption {assumption_id} does not belong to this investigation");
            }
        }
        let identity = self.identity.clone();
        let stamp = now();
        let indicator = WarningIndicator {
            id: Uuid::new_v4(),
            investigation_id: input.investigation_id,
            assumption_id: input.assumption_id,
            title,
            description,
            severity: input.severity,
            direction: input.direction,
            rule: input.rule,
            marking: input.marking,
            provenance: tradecraft_provenance(),
            created_at: stamp,
            updated_at: stamp,
        };
        let transaction = self.connection_mut().transaction()?;
        insert_indicator_record(&transaction, &indicator)?;
        let mut details = Fields::new();
        details.push("title", indicator.title.clone());
        details.push("direction", indicator.direction.as_str());
        details.push("rule", indicator.rule.kind_key());
        details.push("marking", indicator.marking.as_str());
        append_audit_on(
            &transaction,
            indicator.investigation_id,
            &identity,
            AuditKind::IndicatorCreated,
            "Created warning indicator",
            details,
            vec![indicator.id],
        )?;
        touch_investigation(&transaction, indicator.investigation_id)?;
        transaction.commit()?;
        Ok(indicator)
    }

    pub fn delete_warning_indicator(&mut self, indicator_id: Uuid) -> Result<bool> {
        let Some(indicator) = self.get_warning_indicator(indicator_id)? else {
            return Ok(false);
        };
        self.assert_can_mutate(indicator.investigation_id)?;
        let identity = self.identity.clone();
        let transaction = self.connection_mut().transaction()?;
        let deleted = transaction.execute(
            "DELETE FROM warning_indicators WHERE id = ?1",
            params![id(&indicator.id)],
        )?;
        if deleted > 0 {
            let mut details = Fields::new();
            details.push("title", indicator.title.clone());
            append_audit_on(
                &transaction,
                indicator.investigation_id,
                &identity,
                AuditKind::IndicatorDeleted,
                "Deleted warning indicator",
                details,
                vec![indicator.id],
            )?;
            touch_investigation(&transaction, indicator.investigation_id)?;
        }
        transaction.commit()?;
        Ok(deleted > 0)
    }

    pub fn list_key_assumptions(&self, investigation_id: Uuid) -> Result<Vec<KeyAssumption>> {
        let mut assumptions = list_assumption_records(self.connection(), investigation_id)?;
        assumptions.sort_by_key(|assumption| assumption.id);
        Ok(assumptions)
    }

    pub fn list_warning_indicators(&self, investigation_id: Uuid) -> Result<Vec<WarningIndicator>> {
        let mut indicators = list_indicator_records(self.connection(), investigation_id)?;
        indicators.sort_by_key(|indicator| indicator.id);
        Ok(indicators)
    }

    pub fn get_key_assumption(&self, assumption_id: Uuid) -> Result<Option<KeyAssumption>> {
        Ok(get_assumption_record(self.connection(), assumption_id)?)
    }

    pub fn require_key_assumption(&self, assumption_id: Uuid) -> Result<KeyAssumption> {
        self.get_key_assumption(assumption_id)?
            .ok_or_else(|| eyre!("assumption {assumption_id} does not exist"))
    }

    pub fn get_warning_indicator(&self, indicator_id: Uuid) -> Result<Option<WarningIndicator>> {
        Ok(get_indicator_record(self.connection(), indicator_id)?)
    }

    pub fn tradecraft_listing(
        &self,
        investigation_id: Uuid,
        max_marking: Option<Marking>,
    ) -> Result<TradecraftListing> {
        let data = self.load_investigation(investigation_id)?;
        let assumptions = self.list_key_assumptions(investigation_id)?;
        let indicators = self.list_warning_indicators(investigation_id)?;
        Ok(list_tradecraft(
            &data.investigation,
            &assumptions,
            &indicators,
            max_marking,
        ))
    }

    pub fn evaluate_tradecraft(
        &self,
        investigation_id: Uuid,
        max_marking: Option<Marking>,
    ) -> Result<TradecraftReport> {
        let data = self.load_investigation(investigation_id)?;
        let assumptions = self.list_key_assumptions(investigation_id)?;
        let indicators = self.list_warning_indicators(investigation_id)?;
        Ok(evaluate_indicators(
            &data,
            &assumptions,
            &indicators,
            max_marking,
        ))
    }

    fn require_investigation_id(&self, investigation_id: Uuid) -> Result<()> {
        let exists: i64 = self.connection().query_row(
            "SELECT COUNT(*) FROM investigations WHERE id = ?1",
            params![id(&investigation_id)],
            |row| row.get(0),
        )?;
        if exists == 0 {
            bail!("investigation {investigation_id} does not exist");
        }
        Ok(())
    }

    fn assert_linked_records(
        &self,
        investigation_id: Uuid,
        finding_ids: &[Uuid],
        entity_ids: &[Uuid],
    ) -> Result<()> {
        let data = self.load_investigation(investigation_id)?;
        for finding_id in finding_ids {
            if data
                .findings
                .iter()
                .all(|finding| finding.id != *finding_id)
            {
                bail!("finding {finding_id} is not in this case");
            }
        }
        for entity_id in entity_ids {
            if data.entities.iter().all(|entity| entity.id != *entity_id) {
                bail!("entity {entity_id} is not in this case");
            }
        }
        Ok(())
    }
}

fn sorted_ids(ids: &[Uuid]) -> Vec<Uuid> {
    let mut out = ids.to_vec();
    out.sort();
    out.dedup();
    out
}

fn insert_assumption_record(
    connection: &Connection,
    assumption: &KeyAssumption,
) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO key_assumptions (
            id, investigation_id, statement, rationale, sensitivity, confidence, status,
            marking, provenance, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            id(&assumption.id),
            id(&assumption.investigation_id),
            assumption.statement,
            assumption.rationale,
            assumption.sensitivity.as_str(),
            assumption.confidence,
            assumption.status.as_str(),
            assumption.marking.as_str(),
            assumption.provenance.as_str(),
            ts(&assumption.created_at),
            ts(&assumption.updated_at),
        ],
    )?;
    Ok(())
}

fn replace_assumption_links(
    connection: &Connection,
    assumption: &KeyAssumption,
) -> rusqlite::Result<()> {
    connection.execute(
        "DELETE FROM assumption_links WHERE assumption_id = ?1",
        params![id(&assumption.id)],
    )?;
    for finding_id in &assumption.linked_finding_ids {
        connection.execute(
            "INSERT INTO assumption_links (assumption_id, investigation_id, target_kind, target_id)
             VALUES (?1, ?2, 'finding', ?3)",
            params![
                id(&assumption.id),
                id(&assumption.investigation_id),
                id(finding_id)
            ],
        )?;
    }
    for entity_id in &assumption.linked_entity_ids {
        connection.execute(
            "INSERT INTO assumption_links (assumption_id, investigation_id, target_kind, target_id)
             VALUES (?1, ?2, 'entity', ?3)",
            params![
                id(&assumption.id),
                id(&assumption.investigation_id),
                id(entity_id)
            ],
        )?;
    }
    Ok(())
}

fn insert_indicator_record(
    connection: &Connection,
    indicator: &WarningIndicator,
) -> rusqlite::Result<()> {
    let rule_json = serde_json::to_string(&indicator.rule)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    connection.execute(
        "INSERT INTO warning_indicators (
            id, investigation_id, assumption_id, title, description, severity, direction,
            rule_json, marking, provenance, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            id(&indicator.id),
            id(&indicator.investigation_id),
            indicator.assumption_id.map(|value| value.to_string()),
            indicator.title,
            indicator.description,
            indicator.severity.as_str(),
            indicator.direction.as_str(),
            rule_json,
            indicator.marking.as_str(),
            indicator.provenance.as_str(),
            ts(&indicator.created_at),
            ts(&indicator.updated_at),
        ],
    )?;
    Ok(())
}

fn list_assumption_records(
    connection: &Connection,
    investigation_id: Uuid,
) -> rusqlite::Result<Vec<KeyAssumption>> {
    let mut statement = connection.prepare(
        "SELECT id, investigation_id, statement, rationale, sensitivity, confidence, status,
                marking, provenance, created_at, updated_at
         FROM key_assumptions WHERE investigation_id = ?1
         ORDER BY id",
    )?;
    let rows = statement.query_map(params![id(&investigation_id)], map_assumption)?;
    let mut assumptions: Vec<KeyAssumption> = rows.collect::<rusqlite::Result<_>>()?;
    for assumption in &mut assumptions {
        load_assumption_links(connection, assumption)?;
    }
    Ok(assumptions)
}

fn get_assumption_record(
    connection: &Connection,
    assumption_id: Uuid,
) -> rusqlite::Result<Option<KeyAssumption>> {
    let mut assumption = connection
        .query_row(
            "SELECT id, investigation_id, statement, rationale, sensitivity, confidence, status,
                    marking, provenance, created_at, updated_at
             FROM key_assumptions WHERE id = ?1",
            params![id(&assumption_id)],
            map_assumption,
        )
        .optional()?;
    if let Some(assumption) = assumption.as_mut() {
        load_assumption_links(connection, assumption)?;
    }
    Ok(assumption)
}

fn load_assumption_links(
    connection: &Connection,
    assumption: &mut KeyAssumption,
) -> rusqlite::Result<()> {
    let mut statement = connection.prepare(
        "SELECT target_kind, target_id FROM assumption_links
         WHERE assumption_id = ?1
         ORDER BY target_kind, target_id",
    )?;
    let rows = statement.query_map(params![id(&assumption.id)], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut finding_ids = Vec::new();
    let mut entity_ids = Vec::new();
    for row in rows {
        let (kind, target) = row?;
        let parsed = Uuid::parse_str(&target).map_err(|error| conversion_error(1, error))?;
        match kind.as_str() {
            "finding" => finding_ids.push(parsed),
            "entity" => entity_ids.push(parsed),
            _ => {}
        }
    }
    finding_ids.sort();
    entity_ids.sort();
    assumption.linked_finding_ids = finding_ids;
    assumption.linked_entity_ids = entity_ids;
    Ok(())
}

fn list_indicator_records(
    connection: &Connection,
    investigation_id: Uuid,
) -> rusqlite::Result<Vec<WarningIndicator>> {
    let mut statement = connection.prepare(
        "SELECT id, investigation_id, assumption_id, title, description, severity, direction,
                rule_json, marking, provenance, created_at, updated_at
         FROM warning_indicators WHERE investigation_id = ?1
         ORDER BY id",
    )?;
    let rows = statement.query_map(params![id(&investigation_id)], map_indicator)?;
    rows.collect()
}

fn get_indicator_record(
    connection: &Connection,
    indicator_id: Uuid,
) -> rusqlite::Result<Option<WarningIndicator>> {
    connection
        .query_row(
            "SELECT id, investigation_id, assumption_id, title, description, severity, direction,
                    rule_json, marking, provenance, created_at, updated_at
             FROM warning_indicators WHERE id = ?1",
            params![id(&indicator_id)],
            map_indicator,
        )
        .optional()
}

fn map_assumption(row: &rusqlite::Row<'_>) -> rusqlite::Result<KeyAssumption> {
    let sensitivity_raw: String = row.get(4)?;
    let sensitivity = AssumptionSensitivity::parse(&sensitivity_raw)
        .map_err(|error| conversion_error(4, error))?;
    let confidence_raw: i64 = row.get(5)?;
    let confidence = u8::try_from(confidence_raw).map_err(|error| conversion_error(5, error))?;
    if confidence > 100 {
        return Err(conversion_error(
            5,
            crate::model::TradecraftError::new("confidence must be between 0 and 100"),
        ));
    }
    let status_raw: String = row.get(6)?;
    let status =
        AssumptionStatus::parse(&status_raw).map_err(|error| conversion_error(6, error))?;
    let marking_raw: String = row.get(7)?;
    let marking = Marking::parse(&marking_raw).map_err(|error| conversion_error(7, error))?;
    let provenance = row.provenance(8)?;
    if provenance != Provenance::Analyst {
        return Err(conversion_error(
            8,
            crate::model::TradecraftError::new("key assumptions must stay analyst provenance"),
        ));
    }
    Ok(KeyAssumption {
        id: row.uuid(0)?,
        investigation_id: row.uuid(1)?,
        statement: row.get(2)?,
        rationale: row.get(3)?,
        sensitivity,
        confidence,
        status,
        marking,
        provenance,
        linked_finding_ids: Vec::new(),
        linked_entity_ids: Vec::new(),
        created_at: row.timestamp(9)?,
        updated_at: row.timestamp(10)?,
    })
}

fn map_indicator(row: &rusqlite::Row<'_>) -> rusqlite::Result<WarningIndicator> {
    let severity_raw: String = row.get(5)?;
    let severity =
        IndicatorSeverity::parse(&severity_raw).map_err(|error| conversion_error(5, error))?;
    let direction_raw: String = row.get(6)?;
    let direction =
        IndicatorDirection::parse(&direction_raw).map_err(|error| conversion_error(6, error))?;
    let rule_raw: String = row.get(7)?;
    let rule = parse_indicator_rule_json(&rule_raw).map_err(|error| conversion_error(7, error))?;
    let marking_raw: String = row.get(8)?;
    let marking = Marking::parse(&marking_raw).map_err(|error| conversion_error(8, error))?;
    let provenance = row.provenance(9)?;
    if provenance != Provenance::Analyst {
        return Err(conversion_error(
            9,
            crate::model::TradecraftError::new("warning indicators must stay analyst provenance"),
        ));
    }
    Ok(WarningIndicator {
        id: row.uuid(0)?,
        investigation_id: row.uuid(1)?,
        assumption_id: row.opt_uuid(2)?,
        title: row.get(3)?,
        description: row.get(4)?,
        severity,
        direction,
        rule,
        marking,
        provenance,
        created_at: row.timestamp(10)?,
        updated_at: row.timestamp(11)?,
    })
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
    use crate::model::{Confidence, EntityKind, IndicatorRule, Provenance};
    use crate::storage::{NewFinding, Store};

    fn open_store() -> Store {
        Store::open_in_memory().expect("store")
    }

    #[test]
    fn assumption_and_indicator_crud_round_trip() {
        let mut store = open_store();
        let investigation = store.create_investigation("KAC Store", "").expect("case");
        let entity_id = store
            .add_entity(
                investigation.id,
                EntityKind::Domain,
                "example.com",
                Provenance::Collected,
                None,
            )
            .expect("entity");
        let assumption = store
            .create_key_assumption(NewKeyAssumption {
                investigation_id: investigation.id,
                statement: "The domain is attacker owned".into(),
                rationale: "shared hosting".into(),
                sensitivity: AssumptionSensitivity::High,
                confidence: 55,
                status: AssumptionStatus::Unverified,
                marking: Marking::TlpGreen,
                linked_finding_ids: Vec::new(),
                linked_entity_ids: vec![entity_id],
            })
            .expect("assumption");
        assert_eq!(assumption.provenance, Provenance::Analyst);
        assert_eq!(assumption.linked_entity_ids, vec![entity_id]);
        let updated = store
            .set_assumption_status(assumption.id, AssumptionStatus::Fragile)
            .expect("status");
        assert_eq!(updated.status, AssumptionStatus::Fragile);
        let indicator = store
            .create_warning_indicator(NewWarningIndicator {
                investigation_id: investigation.id,
                assumption_id: Some(assumption.id),
                title: "Domain present".into(),
                description: String::new(),
                severity: IndicatorSeverity::Watch,
                direction: IndicatorDirection::Confirms,
                rule: IndicatorRule::EntityKindCountAtLeast {
                    entity_kind: "domain".into(),
                    min_count: 1,
                },
                marking: Marking::Unmarked,
            })
            .expect("indicator");
        let report = store
            .evaluate_tradecraft(investigation.id, None)
            .expect("evaluate");
        assert_eq!(report.summary.triggered_warnings_count, 1);
        assert_eq!(report.assumptions[0].status, AssumptionStatus::Fragile);
        assert!(
            store
                .delete_warning_indicator(indicator.id)
                .expect("delete indicator")
        );
        assert!(
            store
                .delete_key_assumption(assumption.id)
                .expect("delete assumption")
        );
    }

    #[test]
    fn confidence_over_100_and_cross_case_assumption_are_rejected() {
        let mut store = open_store();
        let first = store.create_investigation("Case A", "").expect("a");
        let second = store.create_investigation("Case B", "").expect("b");
        let rejected = store.create_key_assumption(NewKeyAssumption {
            investigation_id: first.id,
            statement: "Too sure".into(),
            rationale: String::new(),
            sensitivity: AssumptionSensitivity::Low,
            confidence: 101,
            status: AssumptionStatus::Unverified,
            marking: Marking::Unmarked,
            linked_finding_ids: Vec::new(),
            linked_entity_ids: Vec::new(),
        });
        assert!(rejected.is_err());
        let assumption = store
            .create_key_assumption(NewKeyAssumption {
                investigation_id: first.id,
                statement: "Owned by A".into(),
                rationale: String::new(),
                sensitivity: AssumptionSensitivity::Medium,
                confidence: 20,
                status: AssumptionStatus::Unverified,
                marking: Marking::Unmarked,
                linked_finding_ids: Vec::new(),
                linked_entity_ids: Vec::new(),
            })
            .expect("assumption");
        let cross = store.create_warning_indicator(NewWarningIndicator {
            investigation_id: second.id,
            assumption_id: Some(assumption.id),
            title: "Cross case".into(),
            description: String::new(),
            severity: IndicatorSeverity::Info,
            direction: IndicatorDirection::Confirms,
            rule: IndicatorRule::FindingTagPresent { tag: "lead".into() },
            marking: Marking::Unmarked,
        });
        assert!(cross.is_err());
        let _ = store
            .create_finding(NewFinding {
                investigation_id: first.id,
                page_id: None,
                title: "lead tag".into(),
                details: String::new(),
                confidence: Confidence::Low,
                provenance: Provenance::Analyst,
                source_ids: Vec::new(),
            })
            .expect("finding");
    }
}
