Fixed

- Subscription DNS import (`import_dns: true`) now strips Clash `proxy-server-nameserver` UDP/TCP entries that reference Clash's own `dns.listen` loopback address, imports Clash top-level `hosts` aliases and IP mappings (unless `use-hosts: false`) for that subscription's node endpoints, and falls back to configured `global.bootstrap_resolver` (never `/etc/resolv.conf`) when `default-nameserver` fails on networks blocking external UDP/53.
