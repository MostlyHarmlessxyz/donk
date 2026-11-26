//! The node-endpoint subset of a subscription's Clash DNS configuration.

use std::net::IpAddr;

use serde_yaml::{Mapping, Value};

use crate::diagnostic::{DiagnosticSources, SettingPath};
use crate::dns::DnsUpstream;
use crate::error::{DetailedConfigError, ErrorCategory};
use crate::types::DnsProtocol;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionDns {
    pub nameservers: Vec<DnsUpstream>,
    pub policies: Vec<SubscriptionDnsPolicy>,
    pub default_nameservers: Vec<DnsUpstream>,
    pub ipv6: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionDnsPolicy {
    pub pattern: String,
    pub upstreams: Vec<DnsUpstream>,
}

impl SubscriptionDns {
    /// Compile only the fields that can affect node endpoint lookups.
    pub fn parse(value: &Value) -> Result<Option<Self>, DetailedConfigError> {
        if value.is_null() {
            return Ok(None);
        }
        let root = value.as_mapping().ok_or_else(|| invalid("dns"))?;
        let ipv6 = root
            .get("ipv6")
            .map(|v| v.as_bool().ok_or_else(|| invalid("ipv6")))
            .transpose()?;
        if root
            .get("respect-rules")
            .is_some_and(|v| v != &Value::Bool(false) && !v.is_null())
        {
            return Err(unsupported("respect-rules"));
        }
        let proxy = servers(root, "proxy-server-nameserver")?;
        let proxy_policy = policies(root, "proxy-server-nameserver-policy")?;
        if proxy.is_empty() && !proxy_policy.is_empty() {
            return Err(invalid("proxy-server-nameserver-policy"));
        }
        let (nameservers, policies) = if proxy.is_empty() {
            for key in ["fallback", "fallback-filter"] {
                if root.get(key).is_some_and(active) {
                    return Err(unsupported(key));
                }
            }
            (
                servers(root, "nameserver")?,
                policies(root, "nameserver-policy")?,
            )
        } else {
            (proxy, proxy_policy)
        };
        let default_nameservers = servers(root, "default-nameserver")?;
        if root.contains_key("default-nameserver") && default_nameservers.is_empty() {
            return Err(invalid("default-nameserver"));
        }
        for (index, server) in default_nameservers.iter().enumerate() {
            let host = server.address.split('/').next().unwrap_or_default();
            let host = if let Some(rest) = host.strip_prefix('[') {
                rest.split(']').next().unwrap_or_default()
            } else if host.parse::<IpAddr>().is_ok() {
                host
            } else {
                host.split(':').next().unwrap_or_default()
            };
            if host.parse::<IpAddr>().is_err() {
                return Err(indexed(invalid("default-nameserver"), index));
            }
        }
        if nameservers.is_empty() && policies.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            nameservers,
            policies,
            default_nameservers,
            ipv6,
        }))
    }

    /// Static labels outrank single-label wildcards, then suffix wildcards.
    pub fn select(&self, host: &str) -> Option<&[DnsUpstream]> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.policies
            .iter()
            .filter_map(|policy| {
                match_rank(&policy.pattern, &host).map(|rank| (rank, policy.upstreams.as_slice()))
            })
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, servers)| servers)
            .or_else(|| (!self.nameservers.is_empty()).then_some(self.nameservers.as_slice()))
    }
}

fn match_rank(pattern: &str, host: &str) -> Option<Vec<u8>> {
    let (prefix, suffix) = if let Some(suffix) = pattern.strip_prefix("+.") {
        ("+", suffix)
    } else if let Some(suffix) = pattern.strip_prefix("*.") {
        ("*", suffix)
    } else if let Some(suffix) = pattern.strip_prefix('.') {
        (".", suffix)
    } else {
        ("", pattern)
    };
    let remaining = host.strip_suffix(suffix)?;
    let matches = match prefix {
        "" => remaining.is_empty(),
        "+" => remaining.is_empty() || remaining.ends_with('.'),
        "." => !remaining.is_empty() && remaining.ends_with('.'),
        "*" => remaining
            .strip_suffix('.')
            .is_some_and(|r| !r.is_empty() && !r.contains('.')),
        _ => false,
    };
    matches.then(|| {
        let mut rank = vec![3; suffix.split('.').count()];
        rank.push(match prefix {
            "" => 3,
            "*" => 2,
            _ => 1,
        });
        rank
    })
}

fn active(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Sequence(v) => !v.is_empty(),
        Value::Mapping(v) => !v.is_empty(),
        Value::Bool(v) => *v,
        _ => true,
    }
}

fn policies(
    root: &Mapping,
    key: &'static str,
) -> Result<Vec<SubscriptionDnsPolicy>, DetailedConfigError> {
    let Some(value) = root.get(key).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let mapping = value.as_mapping().ok_or_else(|| invalid(key))?;
    mapping
        .iter()
        .enumerate()
        .map(|(index, (pattern, value))| {
            let pattern = pattern
                .as_str()
                .ok_or_else(|| indexed(invalid(key), index))?
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let suffix = pattern
                .strip_prefix("+.")
                .or_else(|| pattern.strip_prefix("*."))
                .or_else(|| pattern.strip_prefix('.'))
                .unwrap_or(&pattern);
            if suffix.is_empty()
                || suffix.split('.').any(|label| {
                    label.is_empty()
                        || !label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return Err(indexed(unsupported(key), index));
            }
            let mut upstreams = server_value(value, key).map_err(|e| indexed(e, index))?;
            for (server_index, upstream) in upstreams.iter_mut().enumerate() {
                upstream.name = format!("{key}-{index}-{server_index}");
            }
            if upstreams.is_empty() {
                return Err(indexed(invalid(key), index));
            }
            Ok(SubscriptionDnsPolicy { pattern, upstreams })
        })
        .collect()
}

fn servers(root: &Mapping, key: &'static str) -> Result<Vec<DnsUpstream>, DetailedConfigError> {
    root.get(key)
        .map_or_else(|| Ok(Vec::new()), |v| server_value(v, key))
}

fn server_value(value: &Value, key: &'static str) -> Result<Vec<DnsUpstream>, DetailedConfigError> {
    let values = match value {
        Value::Null => return Ok(Vec::new()),
        Value::String(_) => std::slice::from_ref(value),
        Value::Sequence(values) => values,
        _ => return Err(invalid(key)),
    };
    values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let raw = value
                .as_str()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| indexed(invalid(key), index))?;
            if raw == "system" {
                return Err(indexed(unsupported(key), index));
            }
            let (scheme, address) = raw.split_once("://").unwrap_or(("udp", raw));
            let protocol = match scheme {
                "udp" => DnsProtocol::Udp,
                "tcp" => DnsProtocol::Tcp,
                "tls" => DnsProtocol::Tls,
                "https" => DnsProtocol::Https,
                "quic" => DnsProtocol::Quic,
                _ => return Err(indexed(unsupported(key), index)),
            };
            let endpoint = if address.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("{scheme}://[{address}]")
            } else {
                format!("{scheme}://{address}")
            };
            let url = url::Url::parse(&endpoint).map_err(|_| indexed(invalid(key), index))?;
            if url.host_str().is_none()
                || url.fragment().is_some()
                || !url.username().is_empty()
                || url.password().is_some()
                || (protocol != DnsProtocol::Https
                    && (url.query().is_some() || !matches!(url.path(), "" | "/")))
            {
                return Err(indexed(unsupported(key), index));
            }
            let authority = address.split_once('?').map_or(address, |(head, _)| head);
            let address = if protocol == DnsProtocol::Https && !authority.contains('/') {
                match address.split_once('?') {
                    Some((authority, query)) => format!("{authority}/dns-query?{query}"),
                    None => address.to_owned(),
                }
            } else {
                address.to_owned()
            };
            Ok(DnsUpstream {
                name: format!("{key}-{index}"),
                address,
                protocol,
                tls_server_name: None,
                outbound: Some("direct".into()),
            })
        })
        .collect()
}

fn invalid(key: &'static str) -> DetailedConfigError {
    error(
        key,
        "invalid-subscription-dns",
        "invalid subscription DNS field",
    )
}
fn unsupported(key: &'static str) -> DetailedConfigError {
    error(
        key,
        "unsupported-subscription-dns",
        "subscription DNS field uses unsupported node-resolution semantics",
    )
}
fn error(key: &'static str, code: &'static str, message: &'static str) -> DetailedConfigError {
    let path = SettingPath::new("subscription").field("dns");
    DetailedConfigError::new(
        ErrorCategory::Parse,
        code,
        DiagnosticSources::new(None).root(),
        if key == "dns" { path } else { path.field(key) },
        message,
    )
}
fn indexed(mut error: DetailedConfigError, index: usize) -> DetailedConfigError {
    error.diagnostic.setting = error.diagnostic.setting.clone().index(index + 1);
    error
}
