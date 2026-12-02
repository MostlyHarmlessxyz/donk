Added

- Group `check_http_method`, `check_expect_status`, and `check_reject_location` options for asserting HTTP probe status codes and `Location` redirects per group without marking nodes dead globally.
- Group-scoped assertion exclusion logging, Clash `/proxies` `excluded` details, and Native API `config.x-honk` and `runtime.health[].error` reporting.
- `donk-tool sub` `--url-method`, `--expect-status`, `--reject-location`, and `--check-google-cn` probe flags.
