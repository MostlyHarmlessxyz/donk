use super::*;
use crate::dns::{
    cache::DnsCache,
    runtime::{DnsRuntimeParts, RoutingProjectionSnapshot, RuntimeGeneration},
};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};

mod encrypted;

#[tokio::test]
async fn static_nodes_do_not_acquire_a_subscription_through_negation() {
    let explicit = server(Ipv4Addr::new(192, 0, 2, 2), false).await;
    let bootstrap = server(Ipv4Addr::new(192, 0, 2, 4), false).await;
    let mut config = honk_config::parser::parse_dae_config(&format!("dns {{\n upstream {{\n explicit: 'udp://{}' -> direct\n }}\n routing {{\n request {{\n !subtag(excluded) -> explicit\n }}\n }}\n}}", explicit.address)).unwrap();
    config.global.bootstrap_resolver = bootstrap.address.to_string();
    config
        .nodes
        .push(Node::from_share_link("socks5://static.node.test:443").unwrap());
    let (registry, _runtime, resources) = generation(&config, 4);
    assert_eq!(
        registry
            .resolve_node_host(config.nodes[0].id, "static.node.test")
            .await
            .unwrap(),
        [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4))]
    );
    assert!(explicit.requests.lock().is_empty());
    assert!(!bootstrap.requests.lock().is_empty());
    resources.close().await;
}

struct Server {
    address: SocketAddr,
    requests: Arc<parking_lot::Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn answer(query: &[u8], ip: Ipv4Addr, requests: &parking_lot::Mutex<Vec<String>>) -> Vec<u8> {
    let context = crate::dns::query::QueryContext::parse(query).unwrap();
    requests
        .lock()
        .push(context.qname().unwrap().to_domain_name().unwrap());
    let mut reply = crate::dns::forwarder::make_empty_response(query, &context);
    if context.qtype().unwrap().get() == 1 {
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
        reply.extend_from_slice(&ip.octets());
    }
    reply
}

async fn server(ip: Ipv4Addr, tcp: bool) -> Server {
    let requests = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let captured = Arc::clone(&requests);
    let (address, task) = if tcp {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let captured = Arc::clone(&captured);
                tokio::spawn(async move {
                    while let Ok(len) = stream.read_u16().await {
                        let mut query = vec![0; usize::from(len)];
                        stream.read_exact(&mut query).await.unwrap();
                        let response = answer(&query, ip, &captured);
                        stream.write_u16(response.len() as u16).await.unwrap();
                        stream.write_all(&response).await.unwrap();
                    }
                });
            }
        });
        (address, task)
    } else {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut query = [0; 4096];
            loop {
                let (length, peer) = socket.recv_from(&mut query).await.unwrap();
                socket
                    .send_to(&answer(&query[..length], ip, &captured), peer)
                    .await
                    .unwrap();
            }
        });
        (address, task)
    };
    Server {
        address,
        requests,
        task,
    }
}

fn provider(name: &str, yaml: &str) -> honk_config::subscription::Subscription {
    honk_config::subscription::Subscription {
        name: name.into(),
        import_dns: true,
        imported_dns: honk_config::subscription::dns::SubscriptionDns::parse(
            &serde_yaml::from_str(yaml).unwrap(),
        )
        .unwrap()
        .map(Arc::new),
        ..Default::default()
    }
}

fn generation(
    config: &Config,
    budget: usize,
) -> (
    Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    Arc<DnsRuntime>,
    Arc<ScopedDns>,
) {
    let router =
        Arc::new(crate::dns::routing::DnsRouter::new_from_dns_config(&config.dns).unwrap());
    let budget = DnsSocketBudget::new(budget);
    let pool = Arc::new(pool(config, &config.dns.upstream, Arc::clone(&router), &budget).unwrap());
    let forwarder = Arc::new(
        DnsForwarder::new(
            pool.clone(),
            Arc::new(tokio::sync::Mutex::new(DnsCache::new(8))),
            Arc::clone(&router),
        )
        .with_strategy(config.dns.strategy),
    );
    let dns = prepare(config, pool, router, &budget).unwrap();
    let registry =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap());
    dns.main
        .set_runtime_generation(Arc::clone(&registry))
        .unwrap();
    let runtime = DnsRuntime::new(DnsRuntimeParts {
        generation: RuntimeGeneration::new(1),
        forwarder,
        routing_projection: Arc::new(RoutingProjectionSnapshot::new(
            1,
            Arc::new(crate::routing::Router::new(&[], "direct").unwrap()),
        )),
        outbound_runtime: Some(Arc::clone(&registry)),
        transport: dns.clone(),
    });
    bind(&registry, &runtime, Arc::clone(&dns));
    (registry, runtime, dns)
}

#[tokio::test]
async fn same_host_uses_each_node_source_and_business_query_keeps_local_dns() {
    let first = server(Ipv4Addr::new(127, 0, 0, 2), false).await;
    let second = server(Ipv4Addr::new(127, 0, 0, 3), false).await;
    let ordinary = server(Ipv4Addr::new(127, 0, 0, 4), false).await;
    let endpoint = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let endpoint2 = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 3), port))
        .await
        .unwrap();
    let mut config = Config::default();
    config.dns.strategy = DnsStrategy::Ipv4Only;
    config.global.bootstrap_resolver = ordinary.address.to_string();
    config.dns.upstream[0].address = ordinary.address.to_string();
    for (name, dns) in [("first", &first), ("second", &second)] {
        let sub = provider(name, &format!("nameserver: ['udp://{}']", dns.address));
        let mut node =
            Node::from_share_link(&format!("socks5://{name}:password@shared.node.test:{port}"))
                .unwrap();
        node.subscription_id = Some(sub.id);
        config.subscriptions.push(sub);
        config.nodes.push(node);
    }
    let (registry, runtime, resources) = generation(&config, 8);
    for (index, listener) in [endpoint, endpoint2].into_iter().enumerate() {
        let stream = registry
            .scope_node_dials(
                config.nodes[index].id,
                honk_outbound::util::connect_outbound(
                    &format!("shared.node.test:{port}"),
                    Duration::from_secs(1),
                ),
            )
            .await
            .unwrap();
        let (_, peer) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stream.peer_addr().unwrap().ip(),
            listener.local_addr().unwrap().ip()
        );
        assert!(peer.ip().is_loopback());
    }
    let service = DnsService::with_forwarder(Arc::clone(runtime.forwarder()));
    let query = build_dns_query("shared.node.test", 1);
    let reply = service.resolve(&query, Default::default()).await.unwrap();
    assert_eq!(
        extract_answer_ips(&reply),
        [IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4))]
    );
    assert_eq!(*first.requests.lock(), ["shared.node.test"]);
    assert_eq!(*second.requests.lock(), ["shared.node.test"]);
    assert_eq!(*ordinary.requests.lock(), ["shared.node.test"]);
    resources.close().await;

    config.dns = honk_config::parser::parse_dae_config(&format!("dns {{\n upstream {{\n explicit: 'udp://{}' -> direct\n }}\n routing {{\n request {{\n subtag(first) && qname(shared.node.test) -> explicit\n fallback: explicit\n }}\n }}\n}}", ordinary.address)).unwrap().dns;
    let (registry, _runtime, resources) = generation(&config, 8);
    let addresses = registry
        .resolve_node_host(config.nodes[0].id, "shared.node.test")
        .await
        .unwrap();
    assert_eq!(addresses, [IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4))]);
    let addresses = registry
        .resolve_node_host(config.nodes[1].id, "shared.node.test")
        .await
        .unwrap();
    assert_eq!(addresses, [IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))]);
    assert_eq!(
        first.requests.lock().len(),
        1,
        "explicit override did not query imported upstream"
    );
    resources.close().await;
}

#[tokio::test]
async fn hostname_dns_uses_imported_bootstrap_without_nested_socket_reservation() {
    let bootstrap = server(Ipv4Addr::LOCALHOST, false).await;
    let upstream = server(Ipv4Addr::new(192, 0, 2, 71), true).await;
    let sub = provider(
        "provider",
        &format!(
            "default-nameserver: ['udp://{}']\nnameserver: ['tcp://dns.provider.test:{}']\nipv6: false",
            bootstrap.address,
            upstream.address.port()
        ),
    );
    let mut node = Node::from_share_link("socks5://node.provider.test:443").unwrap();
    node.subscription_id = Some(sub.id);
    let mut config = Config::default();
    config.global.bootstrap_resolver = "127.0.0.1:9".into();
    config.subscriptions.push(sub);
    config.nodes.push(node);
    let (registry, _runtime, resources) = generation(&config, 2);
    let addresses = tokio::time::timeout(
        Duration::from_secs(2),
        registry.resolve_node_host(config.nodes[0].id, "node.provider.test"),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(addresses, [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 71))]);
    assert!(
        bootstrap
            .requests
            .lock()
            .iter()
            .all(|host| host == "dns.provider.test")
    );
    assert!(!bootstrap.requests.lock().is_empty());
    assert_eq!(*upstream.requests.lock(), ["node.provider.test"]);
    resources.close().await;
}

#[tokio::test]
async fn registry_hook_does_not_keep_retired_dns_resources_alive() {
    let mut config = Config::default();
    let sub = provider("provider", "nameserver: ['udp://127.0.0.1:9']");
    let mut node = Node::from_share_link("socks5://node.test:443").unwrap();
    node.subscription_id = Some(sub.id);
    config.nodes.push(node);
    config.subscriptions.push(sub);
    let (registry, runtime, resources) = generation(&config, 8);
    let weak = Arc::downgrade(&resources);
    drop(resources);
    drop(runtime);
    assert!(
        weak.upgrade().is_none(),
        "resolver hook retained its DNS transport owner"
    );
    let error = registry
        .resolve_node_host(config.nodes[0].id, "node.test")
        .await
        .unwrap_err();
    assert!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<honk_outbound::proxy::PacketRejection>()
            .is_some(),
        "expired claim must fail without bootstrap fallback: {error}"
    );
}
