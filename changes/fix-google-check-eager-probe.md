Fixed

- Eagerly probe groups with `check_expect_status` or `check_reject_location` from startup, reload, network change, and periodic/recovery cycles even while idle so initial traffic does not land on an unchecked member.
- Clash `GET /group/{name}/delay` and `GET /proxies/{name}/delay` now use a non-Selector group's full `check_url` specification (HTTP method and response assertions) when configured.
