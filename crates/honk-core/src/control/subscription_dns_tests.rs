use super::tests::support::control_plane;
use honk_config::{Config, subscription::Subscription};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};

struct Fixture {
    address: SocketAddr,
    requests: Arc<parking_lot::Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn dns(address: Ipv4Addr) -> Fixture {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bound = socket.local_addr().unwrap();
    let requests = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let captured = requests.clone();
    let task = tokio::spawn(async move {
        let mut bytes = [0u8; 4096];
        loop {
            let (len, peer) = socket.recv_from(&mut bytes).await.unwrap();
            let query = &bytes[..len];
            let mut offset = 12;
            let mut labels = Vec::new();
            while query[offset] != 0 {
                let length = usize::from(query[offset]);
                offset += 1;
                labels.push(std::str::from_utf8(&query[offset..offset + length]).unwrap());
                offset += length;
            }
            captured.lock().push(labels.join("."));
            offset += 1;
            let is_a = query[offset..offset + 2] == [0, 1];
            let mut answer = query[..offset + 4].to_vec();
            answer[2..4].copy_from_slice(&[0x81, 0x80]);
            answer[6..12].fill(0);
            if is_a {
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
                answer.extend_from_slice(&address.octets());
            }
            socket.send_to(&answer, peer).await.unwrap();
        }
    });
    Fixture {
        address: bound,
        requests,
        task,
    }
}

async fn subscription_http(body: Arc<parking_lot::RwLock<String>>) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let length = stream.read(&mut request).await.unwrap();
            assert!(length > 0);
            let body = body.read().clone();
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        }
    });
    Fixture {
        address,
        requests: Default::default(),
        task,
    }
}

fn body(host: &str, port: u16, upstream: Option<SocketAddr>) -> String {
    let mut body = format!(
        "proxies:\n  - name: fixture\n    type: socks5\n    server: {host}\n    port: {port}\n"
    );
    if let Some(upstream) = upstream {
        body.push_str(&format!("dns:\n  nameserver: ['udp://{upstream}']\n"));
    }
    body
}

#[tokio::test]
async fn fetched_dns_and_nodes_publish_together_and_dns_only_refresh_changes_connection() {
    let first = dns(Ipv4Addr::new(127, 0, 0, 2)).await;
    let second = dns(Ipv4Addr::new(127, 0, 0, 3)).await;
    let fallback = dns(Ipv4Addr::new(127, 0, 0, 4)).await;
    let first_peer = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let port = first_peer.local_addr().unwrap().port();
    let second_peer = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 3), port))
        .await
        .unwrap();
    let source = Arc::new(parking_lot::RwLock::new(body(
        "node.example",
        port,
        Some(first.address),
    )));
    let http = subscription_http(source.clone()).await;
    let sub = Subscription {
        name: "fixture".into(),
        url: format!("http://{}/sub", http.address),
        download_detour: "direct".into(),
        import_dns: true,
        ..Default::default()
    };
    let mut config = Config::default();
    config.global.nfqueue_enable = false;
    config.global.bootstrap_resolver = fallback.address.to_string();
    config.subscriptions.push(sub.clone());
    config.ensure_builtin_nodes();
    let cp = control_plane(config);
    let manager = crate::subscription::SubscriptionManager::new().unwrap();
    let mut old_id = None;
    for (host, dns_server, expected, listener) in [
        (
            "node.example",
            &first,
            Ipv4Addr::new(127, 0, 0, 2),
            &first_peer,
        ),
        (
            "node.example",
            &second,
            Ipv4Addr::new(127, 0, 0, 3),
            &second_peer,
        ),
        (
            "replacement.example",
            &first,
            Ipv4Addr::new(127, 0, 0, 2),
            &first_peer,
        ),
    ] {
        *source.write() = body(host, port, Some(dns_server.address));
        let (content, _, _) = manager.fetch_content(&sub, &mut Vec::new()).await.unwrap();
        let node = content.nodes[0].clone();
        let previous_runtime = cp.runtime_registry.read().get(&node.id);
        if let Some(old) = old_id {
            if host == "node.example" {
                assert_eq!(node.id, old);
            } else {
                assert_ne!(node.id, old);
            }
        }
        old_id = Some(node.id);
        cp.merge_subscription_nodes(sub.id, content, Vec::new())
            .await;
        assert!(
            cp.config.read().await.subscriptions[0]
                .imported_dns
                .is_some()
        );
        let registry = cp.runtime_registry.read().clone();
        assert!(registry.get(&node.id).is_some());
        if let Some(previous) = previous_runtime {
            assert!(
                !Arc::ptr_eq(&previous, &registry.get(&node.id).unwrap()),
                "DNS change retained the old node's connection pools"
            );
        }
        let stream = registry
            .scope_node_dials(
                node.id,
                honk_outbound::util::connect_outbound(
                    &format!("{host}:{port}"),
                    Duration::from_secs(2),
                ),
            )
            .await
            .unwrap_or_else(|error| panic!("{error}; queries={:?}", dns_server.requests.lock()));
        assert_eq!(stream.peer_addr().unwrap().ip(), expected);
        tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(dns_server.requests.lock().iter().any(|name| name == host));
    }
    let generation = cp.runtime_registry.read().generation();
    *source.write() = format!("{}dns: broken\n", body("replacement.example", port, None));
    assert!(manager.fetch_content(&sub, &mut Vec::new()).await.is_err());
    assert_eq!(cp.runtime_registry.read().generation(), generation);
    assert!(
        cp.config.read().await.subscriptions[0]
            .imported_dns
            .is_some()
    );
    let registry = cp.runtime_registry.read().clone();
    let stream = registry
        .scope_node_dials(
            old_id.unwrap(),
            honk_outbound::util::connect_outbound(
                &format!("replacement.example:{port}"),
                Duration::from_secs(2),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        stream.peer_addr().unwrap().ip(),
        Ipv4Addr::new(127, 0, 0, 2)
    );
    *source.write() = body("replacement.example", port, None);
    let (content, _, _) = manager.fetch_content(&sub, &mut Vec::new()).await.unwrap();
    cp.merge_subscription_nodes(sub.id, content, Vec::new())
        .await;
    assert!(
        cp.config.read().await.subscriptions[0]
            .imported_dns
            .is_none()
    );
    assert_ne!(cp.runtime_registry.read().generation(), generation);
    let registry = cp.runtime_registry.read().clone();
    assert_eq!(
        registry
            .resolve_node_host(old_id.unwrap(), "replacement.example")
            .await
            .unwrap(),
        [std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4))]
    );
    assert!(
        fallback
            .requests
            .lock()
            .iter()
            .any(|host| host == "replacement.example")
    );
}

#[tokio::test]
async fn cached_body_and_sighup_keep_the_accepted_dns_source() {
    let first = dns(Ipv4Addr::new(127, 0, 0, 2)).await;
    let newer = dns(Ipv4Addr::new(127, 0, 0, 3)).await;
    let source = Arc::new(parking_lot::RwLock::new(body(
        "cached.example",
        1080,
        Some(first.address),
    )));
    let http = subscription_http(source.clone()).await;
    let sub = Subscription {
        name: "cached".into(),
        url: format!("http://{}/sub", http.address),
        download_detour: "direct".into(),
        import_dns: true,
        ..Default::default()
    };
    let temp = tempfile::tempdir().unwrap();
    let store = crate::subscription::SubscriptionStore::in_dir(temp.path());
    let manager = crate::subscription::SubscriptionManager::new().unwrap();
    manager.fetch_and_store(&sub, Some(&store)).await.unwrap();
    let content = store
        .load_body_with_diagnostics(&sub, &mut Vec::new())
        .await
        .unwrap()
        .unwrap();
    let node_id = content.nodes[0].id;
    let mut config = Config::default();
    config.global.nfqueue_enable = false;
    config.subscriptions.push(sub.clone());
    content.publish_dns(&mut config.subscriptions[0]);
    config.nodes.extend(content.nodes);
    config.ensure_builtin_nodes();
    let cp = control_plane(config);
    let registry = cp.runtime_registry.read().clone();
    let addresses = registry
        .scope_node_dials(
            node_id,
            honk_outbound::bootstrap::resolve_node("cached.example"),
        )
        .await
        .unwrap();
    assert_eq!(
        addresses,
        vec![std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))]
    );
    *source.write() = body("cached.example", 1080, Some(newer.address));
    manager.fetch_and_store(&sub, Some(&store)).await.unwrap();
    let mut replacement = Config::default();
    replacement.global.nfqueue_enable = false;
    replacement.ensure_builtin_nodes();
    replacement.subscriptions.push(sub.clone());
    let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(&[sub]).unwrap();
    let outcome = cp
        .apply_sighup_config(
            replacement,
            Vec::new(),
            &super::DrainTracker::new(),
            &mut authorizations,
            #[cfg(feature = "native-api")]
            None,
            #[cfg(feature = "native-api")]
            None,
        )
        .await
        .unwrap();
    assert!(outcome.accepted());
    assert!(
        cp.config.read().await.subscriptions[0]
            .imported_dns
            .is_some()
    );
    let registry = cp.runtime_registry.read().clone();
    let addresses = registry
        .scope_node_dials(
            node_id,
            honk_outbound::bootstrap::resolve_node("cached.example"),
        )
        .await
        .unwrap();
    assert_eq!(
        addresses,
        vec![std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))]
    );
    assert!(newer.requests.lock().is_empty());

    let old_revision = authorizations
        .revision(cp.config.read().await.subscriptions[0].id)
        .unwrap();
    for enable in [false, true] {
        let mut replacement = (**cp.config.read().await).clone();
        replacement.subscriptions[0].import_dns = enable;
        let outcome = cp
            .apply_sighup_config(
                replacement,
                Vec::new(),
                &super::DrainTracker::new(),
                &mut authorizations,
                #[cfg(feature = "native-api")]
                None,
                #[cfg(feature = "native-api")]
                None,
            )
            .await
            .unwrap();
        assert!(outcome.accepted());
        if !enable {
            let generation = cp.runtime_registry.read().generation();
            let sub = cp.config.read().await.subscriptions[0].clone();
            let (content, _, _) = manager.fetch_content(&sub, &mut Vec::new()).await.unwrap();
            cp.merge_subscription_nodes(sub.id, content, Vec::new())
                .await;
            assert_eq!(
                generation,
                cp.runtime_registry.read().generation(),
                "disabled DNS-only update rebuilt runtime"
            );
            assert!(
                cp.config.read().await.subscriptions[0]
                    .imported_dns
                    .is_none()
            );
        }
    }
    let registry = cp.runtime_registry.read().clone();
    assert_eq!(
        registry
            .resolve_node_host(node_id, "cached.example")
            .await
            .unwrap(),
        [std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))]
    );
    assert!(
        newer
            .requests
            .lock()
            .iter()
            .any(|host| host == "cached.example")
    );
    let sub = cp.config.read().await.subscriptions[0].clone();
    *source.write() = body("cached.example", 1080, Some(first.address));
    let (stale, _, _) = manager.fetch_content(&sub, &mut Vec::new()).await.unwrap();
    let generation = registry.generation();
    let outcome = cp
        .merge_authorized_subscription_nodes_with_drain(
            sub.id,
            old_revision,
            &authorizations,
            stale,
            Vec::new(),
            &super::DrainTracker::new(),
        )
        .await
        .unwrap();
    assert!(
        !outcome.accepted(),
        "old refresh authorization survived an import toggle"
    );
    assert_eq!(cp.runtime_registry.read().generation(), generation);
}
