//! Boundary checks for MCP tool and resource inputs.

use chrono::{DateTime, Utc};
use color_eyre::eyre::{Result, bail};
use uuid::Uuid;

use crate::model::Marking;

pub use crate::config::DEFAULT_MCP_MAX_MARKING;

pub const MAX_QUERY_CHARS: usize = 200;
pub const MAX_REF_CHARS: usize = 200;
pub const MAX_TEXT_CHARS: usize = 8_192;
pub const MAX_KIND_CHARS: usize = 64;
pub const MAX_LIST_ITEMS: usize = 32;
pub const MAX_SEARCH_LIMIT: u32 = 100;
pub const DEFAULT_SEARCH_LIMIT: u32 = 25;
pub const MAX_HOPS: u32 = 4;
pub const DEFAULT_HOPS: u32 = 1;
pub const MAX_PATH_HOPS: usize = 8;

pub fn parse_mcp_ceiling(raw: &str) -> Result<Marking> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Marking::parse(DEFAULT_MCP_MAX_MARKING)
            .map_err(|error| color_eyre::eyre::eyre!(error));
    }
    Marking::parse(trimmed)
        .map_err(|error| color_eyre::eyre::eyre!("invalid MCP max_marking: {error}"))
}

/// Caller ceiling cannot widen past the configured MCP maximum.
pub fn effective_ceiling(config_max: Marking, requested: Option<&str>) -> Result<Marking> {
    let Some(raw) = requested.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(config_max);
    };
    if raw.len() > MAX_KIND_CHARS {
        bail!("max_marking is too long");
    }
    let requested = Marking::parse(raw).map_err(|error| color_eyre::eyre::eyre!("{error}"))?;
    if requested.exceeds(config_max) {
        return Ok(config_max);
    }
    Ok(requested)
}

pub fn require_investigation_ref(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("investigation is required");
    }
    if trimmed.len() > MAX_REF_CHARS {
        bail!("investigation reference is too long");
    }
    if trimmed.chars().any(|ch| ch.is_control()) {
        bail!("investigation reference contains control characters");
    }
    let _ = parse_uuid_if_present(trimmed)?;
    Ok(trimmed.to_string())
}

pub fn require_query(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("query is required");
    }
    if trimmed.chars().count() > MAX_QUERY_CHARS {
        bail!("query is longer than {MAX_QUERY_CHARS} characters");
    }
    Ok(trimmed.to_string())
}

pub fn require_text(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{field} is required");
    }
    if trimmed.chars().count() > MAX_TEXT_CHARS {
        bail!("{field} is longer than {MAX_TEXT_CHARS} characters");
    }
    Ok(trimmed.to_string())
}

pub fn optional_text(raw: Option<&str>, field: &str) -> Result<Option<String>> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => Ok(Some(require_text(value, field)?)),
        None => Ok(None),
    }
}

pub fn require_kind(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("kind is required");
    }
    if trimmed.len() > MAX_KIND_CHARS {
        bail!("kind is too long");
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        bail!("kind must be a short identifier");
    }
    Ok(trimmed.to_string())
}

pub fn parse_uuid_if_present(raw: &str) -> Result<Option<Uuid>> {
    let trimmed = raw.trim();
    if trimmed.len() == 36 && trimmed.contains('-') {
        return Uuid::parse_str(trimmed)
            .map(Some)
            .map_err(|_| color_eyre::eyre::eyre!("invalid UUID {trimmed:?}"));
    }
    Ok(None)
}

pub fn parse_limit(limit: Option<u32>) -> Result<u32> {
    let limit = limit.unwrap_or(DEFAULT_SEARCH_LIMIT);
    if limit == 0 || limit > MAX_SEARCH_LIMIT {
        bail!("limit must be between 1 and {MAX_SEARCH_LIMIT}");
    }
    Ok(limit)
}

pub fn parse_hops(hops: Option<u32>) -> Result<u32> {
    let hops = hops.unwrap_or(DEFAULT_HOPS);
    if hops == 0 || hops > MAX_HOPS {
        bail!("hops must be between 1 and {MAX_HOPS}");
    }
    Ok(hops)
}

pub fn parse_string_list(values: Option<&[String]>, field: &str) -> Result<Vec<String>> {
    parse_ref_list(values, field)
}

/// Citations and short refs (`S-1`, UUIDs) are not identifier-shaped kinds.
pub fn parse_ref_list(values: Option<&[String]>, field: &str) -> Result<Vec<String>> {
    let Some(values) = values else {
        return Ok(Vec::new());
    };
    if values.len() > MAX_LIST_ITEMS {
        bail!("{field} has more than {MAX_LIST_ITEMS} items");
    }
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        out.push(require_text(value, field)?);
        if out.last().is_some_and(|item| item.len() > MAX_REF_CHARS) {
            bail!("{field} item is too long");
        }
    }
    Ok(out)
}

pub fn parse_rfc3339(raw: Option<&str>, field: &str) -> Result<Option<DateTime<Utc>>> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 64 {
        bail!("{field} is too long");
    }
    DateTime::parse_from_rfc3339(raw)
        .map(|stamp| Some(stamp.with_timezone(&Utc)))
        .map_err(|_| color_eyre::eyre::eyre!("{field} must be RFC3339"))
}

pub type AsOfPair = (Option<DateTime<Utc>>, Option<DateTime<Utc>>);

pub fn require_as_of_pair(as_of: Option<&str>, known_at: Option<&str>) -> Result<AsOfPair> {
    let as_of = parse_rfc3339(as_of, "as_of")?;
    let known_at = parse_rfc3339(known_at, "known_at")?;
    if known_at.is_some() && as_of.is_none() {
        bail!("known_at requires as_of");
    }
    Ok((as_of, known_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ceiling_is_green() {
        let actual = parse_mcp_ceiling("").expect("default");
        assert_eq!(actual, Marking::TlpGreen);
    }

    #[test]
    fn caller_cannot_widen_past_config() {
        let actual = effective_ceiling(Marking::TlpGreen, Some("TLP:RED")).expect("clamp");
        assert_eq!(actual, Marking::TlpGreen);
    }

    #[test]
    fn rejects_empty_query_and_bad_uuid_shape() {
        assert!(require_query("   ").is_err());
        assert!(parse_uuid_if_present("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx").is_err());
    }

    #[test]
    fn known_at_requires_as_of() {
        let error = require_as_of_pair(None, Some("2024-01-01T00:00:00Z")).expect_err("pair");
        assert!(error.to_string().contains("known_at requires as_of"));
    }
}
