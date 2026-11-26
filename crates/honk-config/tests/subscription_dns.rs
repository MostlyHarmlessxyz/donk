use honk_config::subscription::dns::SubscriptionDns;

fn parse(text: &str) -> Option<SubscriptionDns> {
    SubscriptionDns::parse(&serde_yaml::from_str(text).unwrap()).unwrap()
}

#[test]
fn subscription_import_is_opt_in_and_strict() {
    for documentation in [
        include_str!("../../../doc/en/reference/subscription.md"),
        include_str!("../../../doc/zh/reference/subscription.md"),
        include_str!("../../../doc/zh-TW/reference/subscription.md"),
    ] {
        let example = documentation
            .split("```dae\n")
            .nth(2)
            .unwrap()
            .split("```")
            .next()
            .unwrap();
        let config = honk_config::parser::parse_dae_config(example).unwrap();
        assert!(config.subscriptions[0].import_dns);
        assert!(!config.subscriptions[1].import_dns);
    }
    let config = honk_config::parser::parse_dae_config("subscription {\n a: 'https://a.invalid/sub' {\n import_dns: yes\n }\n b: 'https://b.invalid/sub'\n}\n").unwrap();
    assert!(config.subscriptions[0].import_dns);
    assert!(!config.subscriptions[1].import_dns);
    let config = honk_config::Config::from_json_str(&config.to_json_string().unwrap()).unwrap();
    assert!(config.subscriptions[0].import_dns);
    assert!(
        honk_config::parser::parse_dae_config(
            "subscription {\n a: 'https://a.invalid/sub' {\n import_dns: typo\n }\n}\n"
        )
        .is_err()
    );
}

#[test]
fn node_policy_uses_mihomo_static_wildcard_and_suffix_precedence() {
    let dns = parse("nameserver: 192.0.2.1\nnameserver-policy:\n '+.example.com': 192.0.2.2\n '*.example.com': 'tcp://192.0.2.3:5353'\n 'a.example.com': [192.0.2.4, 192.0.2.5]\n '.child.example.com': 192.0.2.6\n").unwrap();
    for (name, address) in [
        ("example.com", "192.0.2.2"),
        ("b.example.com", "192.0.2.3:5353"),
        ("A.EXAMPLE.COM.", "192.0.2.4"),
        ("a.b.example.com", "192.0.2.2"),
        ("a.child.example.com", "192.0.2.6"),
        ("other.test", "192.0.2.1"),
    ] {
        assert_eq!(dns.select(name).unwrap()[0].address, address, "{name}");
    }
    assert_eq!(dns.select("a.example.com").unwrap().len(), 2);
}

#[test]
fn proxy_branch_is_independent_and_policy_requires_default_list() {
    let dns = parse("proxy-server-nameserver: 192.0.2.1\nproxy-server-nameserver-policy:\n '+.example.com': 192.0.2.2\nnameserver: {unsupported: true}\nnameserver-policy: { 'geosite:cn': 192.0.2.3 }\nfallback: [192.0.2.4]\n").unwrap();
    assert_eq!(dns.select("example.com").unwrap()[0].address, "192.0.2.2");
    assert_eq!(dns.select("other.test").unwrap()[0].address, "192.0.2.1");
    assert!(
        SubscriptionDns::parse(
            &serde_yaml::from_str("proxy-server-nameserver-policy: { '+.example.com': 192.0.2.2 }")
                .unwrap()
        )
        .is_err()
    );
}

#[test]
fn bootstrap_is_numeric_and_unsupported_semantics_are_located() {
    let dns = parse("nameserver: ['https://dns.example:39933/api-query?name=test', 'quic://dns.example:8853']\ndefault-nameserver: [223.5.5.5, 'tcp://[2001:db8::53]:5353']\nipv6: false\n").unwrap();
    assert_eq!(
        dns.nameservers[0].address,
        "dns.example:39933/api-query?name=test"
    );
    assert_eq!(dns.default_nameservers.len(), 2);
    assert_eq!(dns.ipv6, Some(false));
    assert_eq!(
        parse("nameserver: ['https://dns.example?token=x/y']")
            .unwrap()
            .nameservers[0]
            .address,
        "dns.example/dns-query?token=x/y"
    );
    assert_eq!(
        parse("nameserver: 192.0.2.1\ndefault-nameserver: ['2001:db8::53']")
            .unwrap()
            .default_nameservers[0]
            .address,
        "2001:db8::53"
    );
    for text in [
        "nameserver: [123]",
        "nameserver: ['https://dns.example/query#PROXY']",
        "nameserver: 192.0.2.1\nfallback: [192.0.2.2]",
        "nameserver-policy: { 'geosite:cn': 192.0.2.1 }",
        "nameserver: 192.0.2.1\ndefault-nameserver: ['https://dns.example/query']",
        "nameserver: 192.0.2.1\ndefault-nameserver: []",
        "respect-rules: true",
        "nameserver: system",
    ] {
        let error = SubscriptionDns::parse(&serde_yaml::from_str(text).unwrap()).unwrap_err();
        assert!(
            error
                .diagnostic
                .setting
                .to_string()
                .starts_with("subscription.dns")
        );
        assert!(!error.to_string().contains("dns.example"));
    }
    assert!(parse("{}").is_none());
    assert!(parse("null").is_none());
    let dns = parse("nameserver-policy: { '+.example.com': 192.0.2.1 }").unwrap();
    assert!(dns.select("other.test").is_none());
}
