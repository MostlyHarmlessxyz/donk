//! SIP008 and sing-box node imports normalized through the common Clash builder.

#[cfg(test)]
use honk_config::node::Node;
use serde_yaml::{Mapping, Value};

use super::{IndexedOutcome, IndexedOutcomeKind, chain};

mod sing_box;

enum NormalizedEntry {
    Node {
        explicit_tag: Option<String>,
        detour: Option<String>,
        proxy: Mapping,
    },
    Group {
        explicit_tag: Option<String>,
        reason: &'static str,
    },
    Builtin {
        explicit_tag: Option<String>,
        reason: &'static str,
    },
    Unsupported {
        explicit_tag: Option<String>,
        reason: &'static str,
    },
}

type NodeResult = Result<NormalizedEntry, (Option<String>, &'static str)>;

#[cfg(test)]
pub(super) fn parse_json_subscription(
    value: Value,
    subscription_id: Option<uuid::Uuid>,
) -> anyhow::Result<Vec<Node>> {
    let mut nodes = Vec::new();
    emit_json_subscription(value, subscription_id, |outcome| {
        if let IndexedOutcomeKind::Node(node) = outcome.kind {
            nodes.push(node);
        }
    })?;
    if nodes.is_empty() {
        anyhow::bail!("no supported nodes found in JSON subscription");
    }
    Ok(nodes)
}

pub(super) fn emit_json_subscription(
    value: Value,
    subscription_id: Option<uuid::Uuid>,
    mut emit: impl FnMut(IndexedOutcome),
) -> anyhow::Result<()> {
    match value {
        Value::Sequence(servers) => parse_entries(
            servers,
            subscription_id,
            normalize_sip008,
            "servers",
            &mut emit,
        ),
        Value::Mapping(mut root) => {
            let outbounds = root.remove("outbounds");
            let servers = root.remove("servers");
            match (outbounds, servers) {
                (Some(_), Some(_)) => anyhow::bail!("ambiguous JSON subscription wrapper"),
                (Some(Value::Sequence(outbounds)), None) => parse_entries(
                    outbounds,
                    subscription_id,
                    sing_box::normalize,
                    "outbounds",
                    &mut emit,
                ),
                (Some(_), None) => anyhow::bail!("sing-box 'outbounds' must be an array"),
                (None, Some(Value::Sequence(servers))) => {
                    if let Some(version) = root.remove("version")
                        && !matches!(version.as_u64(), Some(1 | 2))
                    {
                        anyhow::bail!("unsupported SIP008 version");
                    }
                    parse_entries(
                        servers,
                        subscription_id,
                        normalize_sip008,
                        "servers",
                        &mut emit,
                    )
                }
                (None, Some(_)) => anyhow::bail!("SIP008 'servers' must be an array"),
                (None, None) => anyhow::bail!("unsupported JSON subscription wrapper"),
            }
        }
        _ => anyhow::bail!("JSON subscription root must be an object or array"),
    }
}

fn parse_entries(
    entries: Vec<Value>,
    subscription_id: Option<uuid::Uuid>,
    normalize: fn(Value) -> NodeResult,
    path: &'static str,
    emit: &mut impl FnMut(IndexedOutcome),
) -> anyhow::Result<()> {
    let raw_entries = entries
        .into_iter()
        .enumerate()
        .map(|(index, entry)| {
            let ordinal = index + 1;
            match normalize(entry) {
                Ok(NormalizedEntry::Node {
                    explicit_tag,
                    detour,
                    proxy,
                }) => match super::clash::parse_clash_proxy(&proxy, subscription_id, None) {
                    Ok(node) => chain::RawChainEntry::Candidate {
                        ordinal,
                        explicit_tag,
                        detour,
                        node,
                    },
                    Err(error @ (_, reason)) => chain::RawChainEntry::Rejected {
                        ordinal,
                        explicit_tag,
                        kind: if reason.contains("unsupported") {
                            IndexedOutcomeKind::Unsupported(error)
                        } else {
                            IndexedOutcomeKind::Malformed(error)
                        },
                    },
                },
                Ok(NormalizedEntry::Group {
                    explicit_tag,
                    reason,
                }) => chain::RawChainEntry::Group {
                    ordinal,
                    explicit_tag,
                    reason,
                },
                Ok(NormalizedEntry::Builtin {
                    explicit_tag,
                    reason,
                }) => chain::RawChainEntry::Builtin {
                    ordinal,
                    explicit_tag,
                    reason,
                },
                Ok(NormalizedEntry::Unsupported {
                    explicit_tag,
                    reason,
                }) => chain::RawChainEntry::Rejected {
                    ordinal,
                    explicit_tag,
                    kind: IndexedOutcomeKind::Unsupported((None, reason)),
                },
                Err((explicit_tag, reason)) => chain::RawChainEntry::Rejected {
                    ordinal,
                    explicit_tag,
                    kind: IndexedOutcomeKind::Malformed((None, reason)),
                },
            }
        })
        .collect();
    chain::emit_resolved_entries(raw_entries, &[], path, subscription_id, emit);
    Ok(())
}

fn normalize_sip008(value: Value) -> NodeResult {
    let Value::Mapping(mut source) = value else {
        return Err((None, "SIP008 server must be an object"));
    };
    let mut proxy = Mapping::new();
    put(&mut proxy, "type", Value::String("ss".into()));
    move_strings(
        &mut source,
        &mut proxy,
        &[
            ("server", "server"),
            ("method", "cipher"),
            ("remarks", "name"),
            ("plugin", "plugin"),
            ("plugin_opts", "plugin-opts"),
        ],
    )
    .map_err(|reason| (None, reason))?;
    move_credential_strings(&mut source, &mut proxy, &[("password", "password")])
        .map_err(|reason| (None, reason))?;
    match source.remove("server_port") {
        None | Some(Value::Null) => {}
        Some(port) if matches!(port.as_u64(), Some(1..=65535)) => {
            put(&mut proxy, "port", port);
        }
        Some(_) => return Err((None, "SIP008 server port must be an integer")),
    }
    Ok(NormalizedEntry::Node {
        explicit_tag: None,
        detour: None,
        proxy,
    })
}

fn put(mapping: &mut Mapping, key: &str, value: Value) {
    mapping.insert(Value::String(key.into()), value);
}

fn take_optional_string(mapping: &mut Mapping, key: &str) -> Result<Option<String>, &'static str> {
    match mapping.remove(key) {
        Some(Value::String(value)) => Ok(Some(value)),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err("JSON string setting has an invalid type"),
    }
}

fn take_optional_credential(
    mapping: &mut Mapping,
    key: &str,
) -> Result<Option<String>, &'static str> {
    match mapping.remove(key) {
        Some(Value::String(value)) => Ok(Some(value)),
        Some(Value::Number(value)) if value.as_f64().is_some_and(|value| value.is_finite()) => {
            Ok(Some(value.to_string()))
        }
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err("JSON credential setting has an invalid type"),
    }
}

fn move_strings(
    source: &mut Mapping,
    target: &mut Mapping,
    fields: &[(&str, &str)],
) -> Result<(), &'static str> {
    for &(source_key, target_key) in fields {
        if let Some(value) =
            take_optional_string(source, source_key)?.filter(|value| !value.trim().is_empty())
        {
            put(target, target_key, Value::String(value));
        }
    }
    Ok(())
}

fn move_credential_strings(
    source: &mut Mapping,
    target: &mut Mapping,
    fields: &[(&str, &str)],
) -> Result<(), &'static str> {
    for &(source_key, target_key) in fields {
        if let Some(value) = take_optional_credential(source, source_key)? {
            put(target, target_key, Value::String(value));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ech_tests;
