use super::*;
use crate::dns::{
    forwarder::{
        DnsForwarder, DnsUpstreamPool, NodeHostAlias, build_dns_query, extract_answer_ips,
    },
    runtime::{DnsRuntime, RuntimeState, RuntimeTransport},
    transport::DnsSocketBudget,
    upstream_pool::UpstreamPool,
};
use futures::{StreamExt, stream::FuturesUnordered};
use honk_config::dns::{DnsStrategy, DnsUpstream};
use std::sync::Weak;

struct NodePolicy {
    hosts: Vec<String>,
    tags: Vec<String>,
    imported: Option<Arc<honk_config::subscription::dns::SubscriptionDns>>,
    pool: Option<Arc<UpstreamPool>>,
}

pub(crate) struct ScopedDns {
    nodes: HashMap<uuid::Uuid, NodePolicy>,
    main: Arc<UpstreamPool>,
    pools: Vec<Arc<UpstreamPool>>,
    bootstrap: Option<honk_outbound::bootstrap::BootstrapResolver>,
    strategy: DnsStrategy,
}

pub(crate) fn resolution_changed(a: &Config, b: &Config) -> std::collections::HashSet<uuid::Uuid> {
    let common_changed =
        a.dns != b.dns || a.global.bootstrap_resolver != b.global.bootstrap_resolver;
    b.nodes
        .iter()
        .filter(|node| {
            let provider = |config: &Config| {
                config
                    .subscriptions
                    .iter()
                    .find(|s| Some(s.id) == node.subscription_id)
                    .map(|s| (s.name.clone(), s.imported_dns.clone()))
            };
            common_changed || provider(a) != provider(b)
        })
        .map(|node| node.id)
        .collect()
}

fn pool(
    config: &Config,
    upstreams: &[DnsUpstream],
    router: Arc<crate::dns::routing::DnsRouter>,
    budget: &DnsSocketBudget,
) -> anyhow::Result<UpstreamPool> {
    Ok(UpstreamPool::new_with_proxy_and_bootstrap(
        upstreams,
        router,
        None,
        Vec::new(),
        Vec::new(),
        honk_outbound::bootstrap::BootstrapResolver::parse(&config.global.bootstrap_resolver),
        config.dns.strategy,
    )?
    .with_socket_budget(budget.clone())
    .with_timeouts(
        std::time::Duration::from_millis(config.global.dns_resolve_timeout_ms),
        std::time::Duration::from_millis(config.global.connect_timeout_ms),
    ))
}

pub(crate) fn prepare(
    config: &Config,
    main: Arc<UpstreamPool>,
    router: Arc<crate::dns::routing::DnsRouter>,
    budget: &DnsSocketBudget,
) -> anyhow::Result<Arc<ScopedDns>> {
    let mut pools = Vec::new();
    let mut providers = HashMap::new();
    for sub in &config.subscriptions {
        let Some(dns) = sub
            .imported_dns
            .as_ref()
            .filter(|_| sub.import_dns && sub.enabled)
        else {
            continue;
        };
        let all = dns
            .nameservers
            .iter()
            .chain(dns.policies.iter().flat_map(|p| &p.upstreams))
            .cloned()
            .collect::<Vec<_>>();
        let mut imported = pool(config, &all, Arc::clone(&router), budget)?;
        if !dns.default_nameservers.is_empty() {
            let bootstrap = Arc::new(pool(
                config,
                &dns.default_nameservers,
                Arc::clone(&router),
                budget,
            )?);
            let names = dns
                .default_nameservers
                .iter()
                .map(|u| u.name.clone())
                .collect();
            imported = imported.with_endpoint_bootstrap(Arc::new(BootstrapPool {
                pool: Arc::clone(&bootstrap),
                names,
            }));
            pools.push(bootstrap);
        }
        let imported = Arc::new(imported);
        pools.push(Arc::clone(&imported));
        providers.insert(sub.id, imported);
    }
    let nodes = config
        .nodes
        .iter()
        .map(|node| {
            let sub = config
                .subscriptions
                .iter()
                .find(|s| Some(s.id) == node.subscription_id);
            let download = node.xhttp_download_view();
            let hosts = std::iter::once(node.host())
                .chain(download.as_ref().map(Node::host))
                .map(normalize)
                .collect();
            (
                node.id,
                NodePolicy {
                    hosts,
                    tags: sub.map(|s| vec![s.name.clone()]).unwrap_or_default(),
                    imported: sub
                        .filter(|s| s.import_dns && s.enabled)
                        .and_then(|s| s.imported_dns.clone()),
                    pool: sub.and_then(|s| providers.get(&s.id).cloned()),
                },
            )
        })
        .collect();
    Ok(Arc::new(ScopedDns {
        nodes,
        pools,
        main,
        bootstrap: honk_outbound::bootstrap::BootstrapResolver::parse(
            &config.global.bootstrap_resolver,
        ),
        strategy: config.dns.strategy,
    }))
}

#[async_trait::async_trait]
impl RuntimeTransport for ScopedDns {
    async fn close(&self) {
        self.main.close().await;
        for pool in &self.pools {
            pool.close().await;
        }
    }
    fn tasks_failed(&self) -> bool {
        self.main.tasks_failed() || self.pools.iter().any(|p| p.tasks_failed())
    }
    fn reap_idle_resources(&self) -> usize {
        self.main.reap_idle_resources()
            + self
                .pools
                .iter()
                .map(|p| p.reap_idle_resources())
                .sum::<usize>()
    }
}

struct Routing {
    runtime: Weak<DnsRuntime>,
    dns: Weak<ScopedDns>,
    hosts: HashMap<uuid::Uuid, Vec<String>>,
}

pub(crate) fn bind(
    registry: &honk_outbound::runtime::OutboundRuntimeRegistry,
    runtime: &Arc<DnsRuntime>,
    dns: Arc<ScopedDns>,
) {
    registry.bind_node_resolver(Arc::new(Routing {
        runtime: Arc::downgrade(runtime),
        hosts: dns
            .nodes
            .iter()
            .map(|(id, policy)| (*id, policy.hosts.clone()))
            .collect(),
        dns: Arc::downgrade(&dns),
    }));
}

impl honk_outbound::bootstrap::NodeHostResolver for Routing {
    fn lookup(&self, _host: &str) -> Option<honk_outbound::bootstrap::NodeHostLookup> {
        None
    }
    fn lookup_node(
        &self,
        node: uuid::Uuid,
        host: &str,
    ) -> Option<honk_outbound::bootstrap::NodeHostLookup> {
        let host = normalize(host);
        let hosts = self.hosts.get(&node)?;
        if !hosts.contains(&host) || host.parse::<IpAddr>().is_ok() {
            return None;
        }
        let runtime = self.runtime.clone();
        let dns = self.dns.clone();
        Some(Box::pin(async move {
            let runtime = runtime.upgrade().ok_or_else(cancelled)?;
            let dns = dns.upgrade().ok_or_else(cancelled)?;
            if runtime.state() != RuntimeState::Active {
                return Err(cancelled());
            }
            let lease = DnsRuntime::acquire(&runtime);
            let _query_permit = runtime
                .try_acquire_query()
                .map_err(|_| io::Error::other(honk_outbound::proxy::PacketRejection::Capacity))?;
            let future = dns.resolve(runtime.forwarder(), node, &host);
            lease
                .run(std::pin::pin!(future))
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)
        }))
    }
}

fn normalize(host: &str) -> String {
    host.trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}
fn cancelled() -> io::Error {
    io::Error::other(honk_outbound::proxy::PacketRejection::Cancelled)
}

impl ScopedDns {
    async fn resolve(
        &self,
        forwarder: &DnsForwarder,
        node: uuid::Uuid,
        host: &str,
    ) -> anyhow::Result<Vec<IpAddr>> {
        let policy = &self.nodes[&node];
        let target;
        let host = match forwarder.node_host_alias(host)? {
            Some(NodeHostAlias::Addresses(addresses)) => return Ok(addresses),
            Some(NodeHostAlias::Name(name)) => {
                target = name;
                &target
            }
            None => host,
        };
        if !policy.tags.is_empty()
            && let Some(upstream) = forwarder
                .routing_snapshot()
                .select_node_upstream(host, &policy.tags)
        {
            return resolve_pool(
                &self.main,
                &[upstream.to_owned()],
                host,
                self.strategy,
                None,
            )
            .await;
        }
        if let (Some(imported), Some(pool)) = (&policy.imported, &policy.pool)
            && let Some(upstreams) = imported.select(host)
        {
            let names = upstreams.iter().map(|u| u.name.clone()).collect::<Vec<_>>();
            return resolve_pool(pool, &names, host, self.strategy, imported.ipv6).await;
        }
        Ok(honk_outbound::bootstrap::resolve_with(self.bootstrap, host).await?)
    }
}

struct BootstrapPool {
    pool: Arc<UpstreamPool>,
    names: Vec<String>,
}
impl honk_outbound::bootstrap::NodeHostResolver for BootstrapPool {
    fn lookup(&self, host: &str) -> Option<honk_outbound::bootstrap::NodeHostLookup> {
        let (pool, names, host) = (Arc::clone(&self.pool), self.names.clone(), host.to_owned());
        Some(Box::pin(async move {
            resolve_pool(&pool, &names, &host, DnsStrategy::Both, None)
                .await
                .map_err(io::Error::other)
        }))
    }
}

async fn batch(
    pool: &UpstreamPool,
    names: &[String],
    host: &str,
    qtype: u16,
) -> anyhow::Result<Vec<IpAddr>> {
    let query = build_dns_query(host, qtype);
    let context = crate::dns::query::QueryContext::parse(&query)?;
    let mut queries = names
        .iter()
        .map(|name| pool.query(name, &query))
        .collect::<FuturesUnordered<_>>();
    let mut error = anyhow::anyhow!("node DNS has no upstream");
    while let Some(result) = queries.next().await {
        match result {
            Ok(response) => {
                let rcode = crate::dns::response::ResponseTemplate::check(&context, &response)
                    .and_then(|()| crate::dns::response::response_rcode(&response));
                let rcode = match rcode {
                    Ok(rcode) => rcode,
                    Err(cause) => {
                        error = cause.into();
                        continue;
                    }
                };
                if matches!(rcode, 2 | 5) {
                    error = anyhow::anyhow!("node DNS upstream returned SERVFAIL or REFUSED");
                    continue;
                }
                return Ok(extract_answer_ips(&response));
            }
            Err(cause) if honk_outbound::proxy::is_packet_rejection(&cause) => return Err(cause),
            Err(cause) => error = cause,
        }
    }
    Err(error)
}

async fn resolve_pool(
    pool: &UpstreamPool,
    names: &[String],
    host: &str,
    strategy: DnsStrategy,
    ipv6: Option<bool>,
) -> anyhow::Result<Vec<IpAddr>> {
    let v4 = async {
        if strategy != DnsStrategy::Ipv6Only {
            batch(pool, names, host, 1).await
        } else {
            Ok(Vec::new())
        }
    };
    let v6 = async {
        if strategy != DnsStrategy::Ipv4Only && ipv6 != Some(false) {
            batch(pool, names, host, 28).await
        } else {
            Ok(Vec::new())
        }
    };
    let (a, b) = tokio::join!(v4, v6);
    let a = match a {
        Err(error) if honk_outbound::proxy::is_packet_rejection(&error) => return Err(error),
        result => result,
    };
    let b = match b {
        Err(error) if honk_outbound::proxy::is_packet_rejection(&error) => return Err(error),
        result => result,
    };
    let (first, second) = if strategy == DnsStrategy::PreferIpv6 {
        (b, a)
    } else {
        (a, b)
    };
    let mut addresses = Vec::new();
    let mut error = None;
    for result in [first, second] {
        match result {
            Ok(ips) => addresses.extend(ips),
            Err(cause) => error = Some(cause),
        }
    }
    if addresses.is_empty() {
        return Err(error.unwrap_or_else(|| anyhow::anyhow!("node DNS returned no addresses")));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests;
