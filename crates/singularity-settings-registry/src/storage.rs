//! Serialization & Persistence Engine (TOML & SQLite SQL Snapshot Export/Import)
//! for the Singularity 2,165+ Settings Registry.

use crate::schema::{SettingEntry, SettingValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Compact TOML representation storing either user-modified overrides or the full registry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TomlSettingsSnapshot {
    pub version: String,
    #[serde(default)]
    pub overrides: BTreeMap<String, SettingValue>,
}

fn toml_value_to_setting_value(raw: &toml::Value) -> Option<SettingValue> {
    match raw {
        toml::Value::Boolean(b) => Some(SettingValue::Bool(*b)),
        toml::Value::Integer(i) => Some(SettingValue::Int(*i)),
        toml::Value::Float(f) if f.is_finite() => Some(SettingValue::Float(*f)),
        toml::Value::String(s) => Some(SettingValue::Text(s.clone())),
        toml::Value::Table(_) => raw.clone().try_into::<SettingValue>().ok().filter(|v| {
            !matches!(v, SettingValue::Float(f) if !f.is_finite())
        }),
        _ => None,
    }
}

impl TomlSettingsSnapshot {
    pub fn from_entries(entries: &[SettingEntry], only_modified: bool) -> Self {
        let mut overrides = BTreeMap::new();
        for entry in entries {
            if !only_modified || entry.is_modified() {
                overrides.insert(entry.key.clone(), entry.current_value.clone());
            }
        }
        Self {
            version: "1.0.0".to_string(),
            overrides,
        }
    }

    pub fn to_toml_string(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(raw)
    }

    /// Parses a TOML settings snapshot while isolating per-key corruption inside `[overrides]`.
    ///
    /// - Returns `Err(toml::de::Error)` on broken TOML syntax or non-snapshot documents.
    /// - Recovers all valid tagged or plain-scalar overrides even if one or more individual
    ///   entries in `[overrides]` are malformed, returning `(snapshot, corrupted_keys)`.
    pub fn from_toml_str_resilient(raw: &str) -> Result<(Self, Vec<String>), toml::de::Error> {
        if let Ok(snap) = Self::from_toml_str(raw) {
            return Ok((snap, Vec::new()));
        }
        let root: toml::Value = toml::from_str(raw)?;
        let Some(table) = root.as_table() else {
            return Self::from_toml_str(raw).map(|snap| (snap, Vec::new()));
        };
        if !table.contains_key("version") && !table.contains_key("overrides") {
            return Self::from_toml_str(raw).map(|snap| (snap, Vec::new()));
        }

        let version = table
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or("1.0.0")
            .to_string();

        let mut overrides = BTreeMap::new();
        let mut corrupted_keys = Vec::new();

        if let Some(overrides_val) = table.get("overrides") {
            let Some(overrides_table) = overrides_val.as_table() else {
                return Self::from_toml_str(raw).map(|snap| (snap, Vec::new()));
            };
            for (key, val) in overrides_table {
                match toml_value_to_setting_value(val) {
                    Some(parsed) => {
                        overrides.insert(key.clone(), parsed);
                    }
                    None => {
                        corrupted_keys.push(key.clone());
                    }
                }
            }
        }

        Ok((Self { version, overrides }, corrupted_keys))
    }
}

#[derive(Serialize)]
struct TomlSettingsSnapshotRef<'a> {
    version: &'static str,
    overrides: BTreeMap<&'a str, &'a SettingValue>,
}

fn serialize_toml_ref<'a>(
    entries: impl Iterator<Item = &'a SettingEntry>,
) -> Result<String, toml::ser::Error> {
    let overrides: BTreeMap<&'a str, &'a SettingValue> = entries
        .map(|entry| (entry.key.as_str(), &entry.current_value))
        .collect();
    toml::to_string_pretty(&TomlSettingsSnapshotRef {
        version: "1.0.0",
        overrides,
    })
}

/// Zero-clone TOML export borrowing keys and values directly from registry entries.
pub(crate) fn export_toml_borrowed(
    entries: &[SettingEntry],
    only_modified: bool,
) -> Result<String, toml::ser::Error> {
    serialize_toml_ref(
        entries
            .iter()
            .filter(|entry| !only_modified || entry.is_modified()),
    )
}

/// Zero-clone O(M) TOML export over a pre-indexed set of entry indices.
pub(crate) fn export_toml_by_indices(
    entries: &[SettingEntry],
    indices: impl IntoIterator<Item = usize>,
) -> Result<String, toml::ser::Error> {
    serialize_toml_ref(indices.into_iter().filter_map(|idx| entries.get(idx)))
}

#[inline]
fn push_escaped_sql_literal(out: &mut String, input: &str) {
    // Fast path: pure printable ASCII without single quotes requires zero escaping.
    if !input.bytes().any(|b| b == b'\'' || !(0x20..0x7f).contains(&b)) {
        out.push_str(input);
        return;
    }
    for ch in input.chars() {
        match ch {
            '\0' => {}
            '\'' => out.push_str("''"),
            '\r' | '\n' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
}

/// Generates a deterministic SQLite relational transaction script for persisting all settings.
/// Indexes rows by their stable text `key` (`TEXT PRIMARY KEY`) instead of an unstable
/// catalog-order numeric ID so catalog updates never corrupt unrelated settings on upsert.
pub fn export_sqlite_transaction_sql(entries: &[SettingEntry], only_modified: bool) -> String {
    let mut selected: Vec<&SettingEntry> =
        Vec::with_capacity(if only_modified { 16 } else { entries.len() });
    for entry in entries {
        if !only_modified || entry.is_modified() {
            selected.push(entry);
        }
    }
    format_sqlite_transaction_sql(selected)
}

/// O(M) SQLite transaction export over a pre-indexed set of entry indices.
pub(crate) fn export_sqlite_transaction_sql_by_indices(
    entries: &[SettingEntry],
    indices: impl IntoIterator<Item = usize>,
) -> String {
    let selected: Vec<&SettingEntry> = indices
        .into_iter()
        .filter_map(|idx| entries.get(idx))
        .collect();
    format_sqlite_transaction_sql(selected)
}

fn format_sqlite_transaction_sql(mut selected: Vec<&SettingEntry>) -> String {
    selected.sort_unstable_by(|a, b| a.key.cmp(&b.key));

    let mut sql = String::with_capacity(selected.len() * 260 + 320);
    sql.push_str("BEGIN TRANSACTION;\n");
    sql.push_str(
        "CREATE TABLE IF NOT EXISTS singularity_settings (\n\
         key TEXT PRIMARY KEY NOT NULL,\n\
         category TEXT NOT NULL,\n\
         subsystem TEXT NOT NULL,\n\
         value_json TEXT NOT NULL,\n\
         is_modified INTEGER NOT NULL\n\
         );\n",
    );
    sql.push_str("CREATE INDEX IF NOT EXISTS idx_singularity_settings_cat ON singularity_settings(category);\n");

    let mut raw_json_buf: Vec<u8> = Vec::with_capacity(128);
    for entry in selected {
        raw_json_buf.clear();
        let fallback_zero = SettingValue::Float(0.0);
        let (value_to_serialize, is_modified_val) = match &entry.current_value {
            SettingValue::Float(v) if !v.is_finite() => match &entry.default_value {
                SettingValue::Float(dv) if !dv.is_finite() => (&fallback_zero, false),
                other => (other, false),
            },
            other => (other, entry.is_modified()),
        };
        let raw_json = if serde_json::to_writer(&mut raw_json_buf, value_to_serialize).is_ok() {
            std::str::from_utf8(&raw_json_buf).unwrap_or("\"\"")
        } else {
            "\"\""
        };
        let modified_flag = if is_modified_val { '1' } else { '0' };
        sql.push_str(
            "INSERT INTO singularity_settings (key, category, subsystem, value_json, is_modified) VALUES ('",
        );
        push_escaped_sql_literal(&mut sql, &entry.key);
        sql.push_str("', '");
        sql.push_str(entry.category.slug());
        sql.push_str("', '");
        sql.push_str(entry.subsystem.slug());
        sql.push_str("', '");
        push_escaped_sql_literal(&mut sql, raw_json);
        sql.push_str("', ");
        sql.push(modified_flag);
        sql.push_str(
            ") ON CONFLICT(key) DO UPDATE SET category = excluded.category, subsystem = excluded.subsystem, value_json = excluded.value_json, is_modified = excluded.is_modified;\n",
        );
    }

    sql.push_str("COMMIT;\n");
    sql
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{SettingCategory, TargetSubsystem, ValueConstraint};

    fn make_entry(id: usize, key: &str, default: SettingValue, current: SettingValue) -> SettingEntry {
        SettingEntry {
            id,
            key: key.to_string(),
            category: SettingCategory::NetworkDnsHttp3,
            subsystem: TargetSubsystem::RustNetworkPool,
            title: key.to_string(),
            description: "desc".to_string(),
            default_value: default,
            current_value: current,
            constraint: ValueConstraint::Unconstrained,
            chromium_switch: None,
            hot_reloadable: true,
        }
    }

    #[test]
    fn test_sqlite_export_uses_stable_text_primary_key_and_is_id_independent() {
        let v1_entries = vec![
            make_entry(
                1,
                "network.dns.primary_doq_endpoint",
                SettingValue::Text("quic://a.example:853".into()),
                SettingValue::Text("quic://custom.example:853".into()),
            ),
            make_entry(
                2,
                "network.http3.quic_enabled",
                SettingValue::Bool(true),
                SettingValue::Bool(false),
            ),
        ];

        // Simulate a future catalog release where IDs shifted and order changed.
        let v2_entries = vec![
            make_entry(
                502,
                "network.http3.quic_enabled",
                SettingValue::Bool(true),
                SettingValue::Bool(false),
            ),
            make_entry(
                199,
                "network.dns.primary_doq_endpoint",
                SettingValue::Text("quic://a.example:853".into()),
                SettingValue::Text("quic://custom.example:853".into()),
            ),
        ];

        let sql_v1 = export_sqlite_transaction_sql(&v1_entries, true);
        let sql_v2 = export_sqlite_transaction_sql(&v2_entries, true);

        assert!(sql_v1.contains("key TEXT PRIMARY KEY NOT NULL"));
        assert!(!sql_v1.contains("id INTEGER PRIMARY KEY"));
        assert!(!sql_v1.contains("INSERT OR REPLACE"));
        assert!(sql_v1.contains("ON CONFLICT(key) DO UPDATE"));
        assert_eq!(sql_v1, sql_v2, "SQLite export must be invariant to numeric catalog ID shifts");
    }

    #[test]
    fn test_toml_resilient_recovery_and_sqlite_non_finite_float_guard() {
        let corrupted_toml = r#"
version = "1.0.0"

[overrides."ui.sidebar.position"]
type = "Text"
value = "right"

[overrides."broken.variant"]
type = "DoesNotExist"
value = 42

[overrides."broken.nan"]
type = "Float"
value = nan

[overrides]
"downloads.parallel.max_segments_per_file" = 12
"#;
        let (snap, corrupted) =
            TomlSettingsSnapshot::from_toml_str_resilient(corrupted_toml).expect("recover snapshot");
        assert_eq!(snap.version, "1.0.0");
        assert_eq!(snap.overrides.len(), 2);
        assert_eq!(
            snap.overrides.get("ui.sidebar.position"),
            Some(&SettingValue::Text("right".into()))
        );
        assert_eq!(
            snap.overrides.get("downloads.parallel.max_segments_per_file"),
            Some(&SettingValue::Int(12))
        );
        assert!(corrupted.contains(&"broken.variant".to_string()));
        assert!(corrupted.contains(&"broken.nan".to_string()));

        // Broken TOML syntax still fails cleanly
        assert!(TomlSettingsSnapshot::from_toml_str_resilient("not valid [ toml").is_err());

        // Non-finite float directly on SettingEntry must not emit `value:null` in SQLite export
        let bad_float_entry = make_entry(
            1,
            "media.audio.volume_boost_percent",
            SettingValue::Float(100.0),
            SettingValue::Float(f64::NAN),
        );
        let sql = export_sqlite_transaction_sql(&[bad_float_entry], false);
        assert!(!sql.contains("\"value\":null"));
        assert!(sql.contains("100.0"));
    }
}
