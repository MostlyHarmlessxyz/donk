use super::*;
use crate::dns::{
    cache::DnsCache,
    forwarder::{DnsForwarder, DnsUpstreamPool, parse_dns_question},
    routing::DnsRouter,
    runtime::{
        DnsRuntime, DnsRuntimeParts, RoutingProjectionSnapshot, RuntimeGeneration, RuntimeTransport,
    },
};
use std::sync::atomic::{AtomicUsize, Ordering};

struct FamilyPool {
    refusal: bool,
    response_code: u8,
    ipv6_queries: AtomicUsize,
}

#[async_trait::async_trait]
impl DnsUpstreamPool for FamilyPool {
    async fn query(&self, _: &str, query: &[u8]) -> anyhow::Result<Vec<u8>> {
        match parse_dns_question(query).unwrap().1 {
            1 => {
                let error = if self.refusal {
                    std::io::Error::from(honk_outbound::proxy::PacketRejection::Capacity)
                } else {
                    std::io::ErrorKind::ConnectionRefused.into()
                };
                Err(anyhow::Error::new(error).context("A lookup failed"))
            }
            28 => {
                self.ipv6_queries.fetch_add(1, Ordering::SeqCst);
                let mut answer = query.to_vec();
                answer[2..4]
                    .copy_from_slice(&(0x8180 | u16::from(self.response_code)).to_be_bytes());
                answer[6..8].copy_from_slice(&1u16.to_be_bytes());
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                answer.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
                Ok(answer)
            }
            qtype => panic!("unexpected query type {qtype}"),
        }
    }
}

#[async_trait::async_trait]
impl RuntimeTransport for FamilyPool {
    async fn close(&self) {}
}

async fn publish_dns(
    state: &NativeState,
    pool: Arc<FamilyPool>,
    dns: &honk_config::dns::DnsConfig,
) {
    let forwarder = Arc::new(DnsForwarder::new(
        pool.clone(),
        Arc::new(tokio::sync::Mutex::new(DnsCache::new(8))),
        Arc::new(DnsRouter::new_from_dns_config(dns).unwrap()),
    ));
    let provider = state.dns.provider().unwrap();
    let generation = provider.current_generation().get() + 1;
    provider.publish(DnsRuntime::new(DnsRuntimeParts {
        generation: RuntimeGeneration::new(generation),
        forwarder,
        routing_projection: Arc::new(RoutingProjectionSnapshot::new(
            generation,
            Arc::new(crate::routing::Router::new(&[], "direct").unwrap()),
        )),
        outbound_runtime: None,
        transport: pool,
    }));
    struct TestNodeResolver(crate::dns::DnsService);
    impl honk_outbound::bootstrap::NodeHostResolver for TestNodeResolver {
        fn lookup(&self, host: &str) -> Option<honk_outbound::bootstrap::NodeHostLookup> {
            let (dns, host) = (self.0.clone(), host.to_owned());
            Some(Box::pin(async move {
                dns.pin_name_resolution()
                    .map_err(std::io::Error::other)?
                    .resolve(&host)
                    .await
                    .map_err(std::io::Error::other)
            }))
        }
    }
    let registry =
        honk_outbound::runtime::OutboundRuntimeRegistry::build(&state.config.read().await.nodes)
            .unwrap();
    registry.bind_node_resolver(Arc::new(TestNodeResolver(state.dns.clone())));
    *state.runtime_registry.write() = Arc::new(registry);
}

async fn family_preparation(refusal: bool, response_code: u8) {
    let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let node = Node::from_share_link(&format!(
        "socks5://probe.example:{}",
        listener.local_addr().unwrap().port(),
    ))
    .unwrap();
    let node_id = node.id;
    let mut config = Config::default();
    config.nodes.push(node);
    let state = state(config).await;
    let pool = Arc::new(FamilyPool {
        refusal,
        response_code,
        ipv6_queries: AtomicUsize::new(0),
    });
    publish_dns(
        &state,
        pool.clone(),
        &honk_config::dns::DnsConfig::default(),
    )
    .await;
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let input = request(
        json!({"type":"node","node_id":node_id.to_string()}),
        "tcp_connect",
        json!(["tcp"]),
        "any",
    );
    let response = create(
        &state,
        http_request(&input, "family"),
        &RequestId("family".into()),
    )
    .await;
    let accepted = body(response.unwrap()).await;
    let result = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
    if refusal {
        assert_eq!(result["status"], "failed");
        assert_eq!(result["error"]["code"], "unsupported_value");
        assert_eq!(result["result"], Value::Null);
    } else {
        assert_eq!(
            result["result"]["results"][0]["error"],
            "address_unavailable"
        );
        assert_eq!(result["result"]["results"][0]["health_updated"], false);
        if response_code == 0 {
            assert_eq!(result["result"]["results"][1]["state"], "healthy");
            assert_eq!(result["result"]["results"][1]["health_updated"], true);
            let (mut socket, peer) =
                tokio::time::timeout(Duration::from_secs(1), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(peer.is_ipv6());
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        } else {
            assert_eq!(
                result["result"]["results"][1]["error"],
                "address_unavailable"
            );
            assert_eq!(result["result"]["results"][1]["health_updated"], false);
        }
    }
    stop.send(true).unwrap();
    worker.await.unwrap();
    assert_eq!(pool.ipv6_queries.load(Ordering::SeqCst), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
    let observations = state.alive_set.health_observations(node_id);
    if refusal || response_code != 0 {
        assert!(
            observations.is_empty(),
            "unusable DNS answers cannot publish health"
        );
    } else {
        assert!(observations.iter().any(
            |sample| sample.ip_version == IpVersion::V6 && sample.state == HealthState::Healthy
        ));
        assert!(
            !observations
                .iter()
                .any(|sample| sample.ip_version == IpVersion::V4)
        );
    }
    state.dns.provider().unwrap().shutdown().await;
}

#[tokio::test]
async fn typed_dns_refusal_blocks_usable_sibling_before_dial_or_health() {
    family_preparation(true, 0).await;
}

#[tokio::test]
async fn ordinary_dns_failure_keeps_usable_sibling_and_skips_missing_family() {
    family_preparation(false, 0).await;
}

#[tokio::test]
async fn negative_dns_answer_addresses_cannot_admit_a_probe() {
    family_preparation(false, 3).await;
}

#[tokio::test]
async fn asis_dns_routing_falls_back_to_bootstrap_for_probe_targets() {
    // Bootstrap DNS is process-global; isolate it from parallel core tests.
    if crate::test_support::run_exact_in_child(
        "HONK_PROBE_BOOTSTRAP_FALLBACK_CHILD",
        "native_api::probes::tests::preparation::asis_dns_routing_falls_back_to_bootstrap_for_probe_targets",
    ) {
        return;
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = Node::from_share_link(&format!(
        "socks5://localhost:{}",
        listener.local_addr().unwrap().port(),
    ))
    .unwrap();
    let node_id = node.id;
    let mut config = Config::default();
    config.nodes.push(node);
    let state = state(config).await;
    let mut dns = honk_config::dns::DnsConfig::default();
    dns.routing.request.fallback = honk_config::dns::DnsRequestAction::AsIs;
    let pool = Arc::new(FamilyPool {
        refusal: false,
        response_code: 0,
        ipv6_queries: AtomicUsize::new(0),
    });
    publish_dns(&state, pool.clone(), &dns).await;
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let input = request(
        json!({"type":"node","node_id":node_id.to_string()}),
        "tcp_connect",
        json!(["tcp"]),
        "ipv4",
    );
    let response = create(
        &state,
        http_request(&input, "asis"),
        &RequestId("asis".into()),
    )
    .await;
    let accepted = body(response.unwrap()).await;
    let result = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
    assert_eq!(result["result"]["results"][0]["state"], "healthy");
    assert_eq!(result["result"]["results"][0]["health_updated"], true);
    let (mut socket, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    stop.send(true).unwrap();
    worker.await.unwrap();
    assert_eq!(pool.ipv6_queries.load(Ordering::SeqCst), 0);
    state.dns.provider().unwrap().shutdown().await;
}

#[tokio::test]
async fn same_hostname_nodes_keep_distinct_addresses_during_native_probe_preparation() {
    struct Resolver {
        addresses: HashMap<uuid::Uuid, IpAddr>,
        calls: Arc<parking_lot::Mutex<Vec<uuid::Uuid>>>,
    }
    impl honk_outbound::bootstrap::NodeHostResolver for Resolver {
        fn lookup(&self, _: &str) -> Option<honk_outbound::bootstrap::NodeHostLookup> {
            None
        }
        fn lookup_node(
            &self,
            node: uuid::Uuid,
            host: &str,
        ) -> Option<honk_outbound::bootstrap::NodeHostLookup> {
            assert_eq!(host, "shared.node.test");
            self.calls.lock().push(node);
            let address = self.addresses[&node];
            Some(Box::pin(async move { Ok(vec![address]) }))
        }
    }
    let first = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
    let port = first.local_addr().unwrap().port();
    let second = tokio::net::TcpListener::bind(format!("127.0.0.3:{port}"))
        .await
        .unwrap();
    let nodes = ["first", "second"].map(|name| {
        Node::from_share_link(&format!("socks5://{name}:password@shared.node.test:{port}")).unwrap()
    });
    let registry = OutboundRuntimeRegistry::build(&nodes).unwrap();
    let calls = Arc::new(parking_lot::Mutex::new(Vec::new()));
    registry.bind_node_resolver(Arc::new(Resolver {
        addresses: [
            (nodes[0].id, first.local_addr().unwrap().ip()),
            (nodes[1].id, second.local_addr().unwrap().ip()),
        ]
        .into(),
        calls: Arc::clone(&calls),
    }));
    let mut config = Config::default();
    config.nodes.extend(nodes.clone());
    config.groups.push(
        serde_json::from_value(
            json!({"name":"root","nodes":nodes.iter().map(|node| node.id).collect::<Vec<_>>()}),
        )
        .unwrap(),
    );
    let state = state(config).await;
    *state.runtime_registry.write() = Arc::new(registry);
    let identity = state.observation.core.catalog.snapshot();
    let input = request(
        json!({"type":"group","group_id":identity.groups["root"]}),
        "tcp_connect",
        json!(["tcp"]),
        "ipv4",
    );
    let (stop, receiver) = watch::channel(false);
    let worker = state.observation.probes.start(Arc::clone(&state), receiver);
    let accepted = body(
        create(
            &state,
            http_request(&input, "scoped-nodes"),
            &RequestId("scoped-nodes".into()),
        )
        .await
        .unwrap(),
    )
    .await;
    let result = terminal(&state, accepted["operation_id"].as_str().unwrap()).await;
    assert_eq!(result["result"]["results"].as_array().unwrap().len(), 2);
    for row in result["result"]["results"].as_array().unwrap() {
        assert_eq!(row["state"], "healthy", "{result}");
    }
    for listener in [first, second] {
        tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
    }
    let calls = calls.lock().clone();
    assert_eq!(calls.len(), 2);
    assert!(nodes.iter().all(|node| calls.contains(&node.id)));
    stop.send(true).unwrap();
    worker.await.unwrap();
    state.dns.provider().unwrap().shutdown().await;
}
