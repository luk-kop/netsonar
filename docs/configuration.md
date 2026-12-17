# Configuration Reference

See [`../examples/config.yaml`](../examples/config.yaml) for a complete working example.

## Example Config and Dashboard Sync

The [`../examples/config.yaml`](../examples/config.yaml) and [`../grafana/dashboards/shared/netsonar.json`](../grafana/dashboards/shared/netsonar.json) are designed to work together out of the box. The example config uses a specific set of tag keys, and the dashboard expects those same keys as Prometheus labels to populate its columns:

| Tag Key in Config    | Dashboard Column | Description                                      |
|----------------------|------------------|--------------------------------------------------|
| `service`            | Service          | Logical service name (e.g. `api-pub`, `rds`)     |
| `scope`              | Scope            | Network scope (`local`, `external`)              |
| `impact`             | Impact           | Business impact level (`critical`, `high`, `medium`, `low`) |
| `target_region`      | Region           | Target's cloud region (e.g. `eu-central-1`)      |
| `target_partition`   | Partition        | Network partition (e.g. `global`, `china`)        |
| `target_account`     | Account          | Account or environment identifier                |
| `target_type`        | Target Type      | Target class such as `private` or `public`       |

If you add, remove, or rename tag keys in your config, update the dashboard transformations accordingly — otherwise columns will appear empty or extra labels will be hidden.

The dashboard also references the `impact` label directly in the "Critical Failures" stat panel (`impact="critical"`). If you use different values for impact levels, update that PromQL query to match.

## Agent Settings

```yaml
agent:
  listen_addr: ":9275"          # HTTP listen address for /metrics; restart required to change
  metrics_path: "/metrics"      # Metrics endpoint path; restart required to change
  default_interval: 30s         # Default probe interval (applied when target omits interval)
  default_timeout: 5s           # Default probe timeout (applied when target omits timeout)
  initial_probe_jitter: 0s      # Random delay before first probe per target (0 disables)
  default_icmp_payload_sizes:   # Default ICMP payload sizes for MTU probes (descending)
    [1472, 1392, 1372, 1272, 1172, 1072]
  log_level: info               # Log level: debug, info, warn, error
  log_format: text              # Log format: text, json; restart required to change
  enable_runtime_metrics: false # Expose Go/process metrics; restart required to change
  allowed_tag_keys:             # Optional: restrict tag keys to this allowlist
    - service
    - scope
    - impact
    - target_region
    - target_partition
    - target_account
  dns_resolver: ""              # Optional: override DNS resolver for hostname → IP lookups across all probes
                                #          ""  = system resolver path (default)
                                #          "<ip>:<port>" = pinned resolver (e.g. "127.0.0.1:5353")
                                #          Hostnames rejected. See probe-types.md "Resolver selection".
```

When `allowed_tag_keys` contains entries, targets may only use tag keys from this list. When absent or empty, the agent collects tag keys dynamically from all targets (limited to 30 unique keys).

If `listen_addr` is omitted, it defaults to `:9275`. If `metrics_path` is
omitted, it defaults to `/metrics`. Both are startup-only; changing either
requires restarting the agent (SIGHUP reload will reject the change).

To validate that the configured `listen_addr` is bindable, ICMP/MTU sockets
work for the runtime user, and the system resolver is reachable for DNS
targets, run `./bin/netsonar --doctor --config <path>` before starting the
agent. See [doctor.md](doctor.md) for the full check list.

`initial_probe_jitter` defaults to `0s`. When set, each target waits a random
duration from `0` through `initial_probe_jitter` before its first probe after
startup or reload. Later probes keep their configured `interval`. The jitter
must not exceed the shortest effective target interval after defaults are
applied. To smooth startup and reload bursts, a practical default is to set
`initial_probe_jitter` equal to the shortest common probe interval.

`log_format` defaults to `text`. Use `json` when logs are collected by systems
such as Loki, CloudWatch, Fluent Bit, or any pipeline that benefits from
structured fields. `log_level` can be changed with a SIGHUP reload, but
`log_format` is startup-only; changing it requires restarting the agent.

`enable_runtime_metrics` defaults to `false`. When set to `true`, NetSonar
adds standard Go runtime and process metrics such as `go_goroutines` and
`process_cpu_seconds_total` to the existing `/metrics` endpoint. The setting is
startup-only because these collectors are registered when the metrics exporter
is created.

> **Security note.** Process metrics expose details about the running binary
> (PID, start time, open file descriptors, virtual/resident memory, CPU
> seconds) that can aid an attacker fingerprinting the host. The `/metrics`
> endpoint should not be reachable from untrusted networks regardless of this
> setting, but the exposure is broader when runtime/process metrics are
> enabled. Restrict `/metrics` to a scrape network (firewall, listen on a
> private interface, or front it with an authenticating reverse proxy)
> before enabling `enable_runtime_metrics` in environments where the
> endpoint might otherwise be reachable.

Text log example:

```text
level=WARN msg="probe failed" target_name=egress-proxy target=example.com:443 probe_type=proxy_connect duration=23ms error="proxy CONNECT returned status 407"
```

JSON log example:

```json
{"time":"2026-04-15T20:31:22.123456789Z","level":"WARN","msg":"probe failed","target_name":"egress-proxy","target":"example.com:443","probe_type":"proxy_connect","duration":"23ms","error":"proxy CONNECT returned status 407"}
```

## Proxy Registry

Proxy-capable targets reference proxies by name. Define those proxies once in
the top-level `proxies` registry:

Migrating to `v0.8.0` from the older per-target proxy field is covered in
[Proxy Registry Migration](migrations/proxy-registry.md).

```yaml
proxies:
  infra-egress:
    url: "https://infra-proxy.example.internal:8443"
    tls_skip_verify: false
    username_env: "NETSONAR_PROXY_USER"
    password_file: "/run/secrets/netsonar_proxy_pass"
```

Registry keys are the `proxy_name` values used by targets. Names must match
`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, and a config may define at most 64
proxies. This is a guardrail against generated-config mistakes, not a
performance tuning target.

Every proxy entry is fully validated and credential-resolved at startup and on
every reload attempt, even when no current target references it. Invalid unused
entries, missing credential environment variables, or unreadable credential
files reject the config load/reload.

`proxies.<name>.url` must be a clean `http://host[:port]` or
`https://host[:port]` endpoint. Hostnames, IPv4 literals, and bracketed IPv6
literals are supported. URL userinfo, path including `/`, query, fragment,
relative URLs, invalid ports, and non-HTTP schemes are rejected. The effective
endpoint lowercases the scheme and host, preserves explicit ports, and does not
add default ports; `http://proxy.example.internal` and
`http://proxy.example.internal:80` are intentionally different endpoints. The
same canonical endpoint may not be registered under two proxy names.

Proxy authentication is configured with exactly one username source
(`username`, `username_env`, or `username_file`) and exactly one password source
(`password_env` or `password_file`). Inline `password` is not supported.
`*_file` paths must be absolute. Values read from environment variables or
files trim only trailing `\n` and `\r`; leading, embedded, tab, and trailing
non-newline whitespace is preserved.

Resolved credential values are read during startup and reload attempts. Changing
only the value behind the same env/file source does not change the config hash
and does not restart targets. If credential resolution fails during reload, the
reload is rejected and the previous config remains active.

`proxies.<name>.tls_skip_verify` controls TLS verification for an HTTPS proxy
endpoint only. It is invalid for `http://` proxy endpoints. Target
`probe_opts.tls_skip_verify` controls only target TLS verification.

Probe traffic ignores `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, and their
lowercase variants. Proxy routing is controlled only by `target.proxy_name`.
This rule applies to probe traffic; future non-probe HTTP clients in the agent
may opt into environment proxy behavior explicitly.

## Target Definition

```yaml
targets:
  - name: "api-gw-pub-eu"                                              # Unique identifier (required)
    address: "api-gw-pub.example.internal:443"                               # Target address (required)
    probe_type: tcp                                                     # Probe type (required)
    interval: 30s                                                       # Override agent default_interval
    timeout: 3s                                                         # Override agent default_timeout (must be ≤ interval)
    tags:                                                               # Prometheus labels (dynamic, max 20)
      service: api-gw-pub
      scope: local
      impact: critical
      target_region: eu-central-1
      target_partition: global
      target_account: ep-devops-eu1
      target_type: private
    dns_resolver: ""                                                    # Optional: override agent.dns_resolver
                                                                        #   field omitted → inherit agent.dns_resolver
                                                                        #   ""           → opt out, use system resolver
                                                                        #   "ip:port"    → use this resolver for this target
    proxy_name: ""                                                      # Optional for http/http_body/tls_cert, required for proxy_connect
    probe_opts:                                                         # Probe-type-specific options
      # (see Probe Types section)
```

### Dynamic Tags

Tag keys are not hardcoded in the agent binary. They are collected dynamically from the configuration at startup and used as Prometheus label names. See [Dynamic Labels](metrics.md#dynamic-labels) in the Metrics Reference for details.

When `allowed_tag_keys` is configured, only those keys are permitted — any target using a key outside the list is rejected at config load time. The allowlist itself is limited to **30 entries** (`MaxGlobalTagKeys`). When `allowed_tag_keys` is absent or empty, the agent collects keys dynamically from all targets, subject to the same safety limit of 30 unique keys. This cap exists because every unique tag key becomes a Prometheus label on every metric series, and high label cardinality degrades TSDB performance.

All tag keys (whether from the allowlist or collected dynamically) must be valid Prometheus label names (`[a-zA-Z_][a-zA-Z0-9_]*`) and must not collide with reserved labels (`target`, `target_name`, `probe_type`, `proxy_name`, `proxy_endpoint`). `network_path` is not reserved; if you use it as a user tag, it has no built-in routing semantics.

```mermaid
flowchart TD
    Start([Config load]) --> Mode{allowed_tag_keys<br/>configured?}

    Mode -- "Yes (allowlist)" --> LenCheck{"<= 30 keys,<br/>no duplicates?"}
    Mode -- "No (dynamic)" ----> Collect[Collect unique keys<br/>from all targets] --> GlobalCheck{"<= 30 unique keys?"}

    LenCheck -- No --> Reject1([REJECT])
    LenCheck -- Yes --> Validate
    GlobalCheck -- Yes --> Validate
    GlobalCheck -- No --> Reject2([REJECT])

    Validate[Validate each key:<br/>valid label name,<br/>no fixed-label collision] -- Fail --> Reject3([REJECT])
    Validate -- Pass --> PerTarget{"Each target <= 20 tags?"}

    PerTarget -- No --> Reject4([REJECT])
    PerTarget -- Yes --> OK([OK])

    style Reject1 fill:#f96
    style Reject2 fill:#f96
    style Reject3 fill:#f96
    style Reject4 fill:#f96
    style OK fill:#6c6
```

## Validation Rules

- Unknown YAML fields are rejected so typos fail at config load time
- `agent.metrics_path` must start with `/`, must be a plain path without whitespace, control characters, or ServeMux wildcards, and must not be `/healthz` or `/readyz`
- `name` must be unique across all targets
- `address` must be non-empty
- `probe_type` must be one of: `tcp`, `http`, `icmp`, `mtu`, `dns`, `tls_cert`, `http_body`, `proxy_connect`
- After defaults are applied, `interval` must be > 0 (set `target.interval` or `agent.default_interval`)
- After defaults are applied, `timeout` must be > 0 (set `target.timeout` or `agent.default_timeout`)
- `timeout` must be ≤ `interval`
- `agent.initial_probe_jitter` must be ≥ 0 and must not exceed the shortest effective target interval
- `tags` must have at most 20 entries per target (the 4 fixed labels are not counted towards this limit)
- Tag keys must be valid Prometheus label names (`[a-zA-Z_][a-zA-Z0-9_]*`)
- Tag keys must not collide with reserved labels (`target`, `target_name`, `probe_type`, `proxy_name`, `proxy_endpoint`)
- `allowed_tag_keys` must not contain duplicates and must not exceed 30 entries (`MaxGlobalTagKeys`)
- In dynamic mode (no allowlist), at most 30 unique tag keys across all targets (fixed labels excluded from this count)
- `icmp` and `mtu` reject literal IPv6 addresses because these probes currently use IPv4-only ICMP sockets
- `icmp_payload_sizes` must be sorted in descending order
- `dns_query_type` must be one of: `A`, `AAAA`, `CNAME`
- Non-zero ICMP options `ping_count` and `ping_interval` are supported only by `icmp`
- Non-zero MTU options `icmp_payload_sizes`, `expected_min_mtu`, `mtu_retries`, and `mtu_per_attempt_timeout` are supported only by `mtu`
- Non-empty DNS options `dns_query_name`, `dns_query_type`, `dns_server`, and `dns_expected` are supported only by `dns`
- For `dns`, `dns_server` must be empty or an IP literal (e.g. `8.8.8.8:53`, `[2001:db8::1]:53`, or bare IP `8.8.8.8` which auto-appends `:53`). An explicit port must be a decimal number from 1 to 65535. **Hostnames are rejected** at config load time — this is a breaking change vs earlier behavior; see [Resolver selection](probe-types.md#resolver-selection) for the rationale.
- `agent.dns_resolver` and `target.dns_resolver` must be empty or an IP literal with port (`8.8.8.8:53`, `[2001:db8::1]:53`); hostnames and bare IPs without port are rejected. See [Resolver selection](probe-types.md#resolver-selection) for three-state semantics (omit / explicit `""` / value).
- For `http` and `http_body`, `method` must be one of: `GET`, `HEAD`, `POST`; an empty value defaults to `GET`
- For `http` and `http_body`, `headers` may define custom request headers as string key/value pairs. Header names are case-insensitive, so names that differ only by case (e.g. `Content-Type` and `content-type`) are rejected as duplicates
- For `http` and `http_body`, every `expected_status_codes` value must be a valid HTTP status code in the range `100`-`599`; an empty list accepts any response that completes according to the probe's body-read semantics
- Non-empty HTTP request options are rejected on unsupported probe types: `method`, `headers`, `sensitive_headers`, `follow_redirects: true`, and non-empty `expected_status_codes` are supported only by `http` and `http_body`
- `tls_skip_verify: true` is supported only by `http`, `http_body`, and `tls_cert`
- For `http`, `response_body_limit_bytes` must be >= 0. `0` or omitted uses the 1 MiB default; positive values set the capped response body read limit in bytes. Larger bodies do not fail the probe, and `probe_http_response_truncated` reports the truncation.
- Large `response_body_limit_bytes` values are legal but increase bandwidth usage and can lengthen `probe_duration_seconds` and `probe_phase_duration_seconds{phase="transfer"}` for large responses.
- Positive `response_body_limit_bytes` is supported only by `http`
- For `http`, `request_body_bytes` must be >= 0 and <= 16777216 (16 MiB). `0` or omitted sends no generated request body; positive values require explicit `method: POST`.
- `request_body_bytes` is rejected for `http_body` and all non-HTTP probe types.
- `tls_emit_cert_metrics: true` is supported only for `http` probes. It emits `probe_tls_cert_*` metrics for HTTPS targets without changing TLS handshake or certificate verification behavior.
- For `http_body`, `body_match_regex` must be a valid Go regular expression
- `body_match_regex` and `body_match_string` are supported only by `http_body`
- `proxy_name` is required when `probe_type` is `proxy_connect`; optional for `http`, `http_body`, and `tls_cert`; rejected when non-empty for `tcp`, `icmp`, `mtu`, and `dns`
- For `proxy_connect`, `address` must be `host:port`, not a URL. CONNECT policy is host-and-port based and does not include an HTTP path.
- For `tcp`, `address` must be `host:port` with port in range `1`-`65535`. URL syntax is rejected.
- For `proxy_connect`, `expected_proxy_connect_status_codes` may list valid HTTP status codes in the range `100`-`599`; when set, `probe_success=1` means the proxy returned one of those CONNECT response statuses. Use this for explicit negative tests such as expected Squid `403` denies.
- `expected_status_codes` is rejected for `proxy_connect`; it applies only to target HTTP responses from `http` and `http_body` probes.
- Proxy registry keys and target `proxy_name` values must match `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`
- `proxies.<name>.url` must be `http://host[:port]` or `https://host[:port]`; URL userinfo, path including `/`, query, fragment, invalid ports, relative URLs, and non-HTTP schemes are rejected
- Proxy auth uses `username`, `username_env`, or `username_file` plus `password_env` or `password_file`; inline `password` and URL userinfo are not supported
- `proxies.<name>.tls_skip_verify` controls TLS verification for an HTTPS proxy endpoint only. `probe_opts.tls_skip_verify` applies to target TLS.
- `mtu_retries` must be ≥ 1 when specified; it counts total attempts including the first, and only timeouts are retried
- `mtu_per_attempt_timeout` must be > 0 and ≤ `timeout` when specified
- `icmp_payload_sizes` and `agent.default_icmp_payload_sizes` values must be between 1 and 65507 bytes (IPv4 maximum minus IP and ICMP headers)
- `expected_min_mtu` must be > 0; defaults to `largest_payload + 28` when not set

MTU timeout budgets are advisory: when an MTU target's effective `timeout` is below
`(1 + len(icmp_payload_sizes)) × mtu_retries × mtu_per_attempt_timeout`, the agent
logs a warning at startup and after an accepted reload. `netsonar -doctor` shows
the same warning without failing the check. The budget excludes DNS and execution
overhead; a shorter timeout risks an `inconclusive` result, but many probes finish
earlier. Defaults and probe scheduling are unchanged. See
[MTU probe timing](mtu-pmtud.md#impact-on-probe-timing).
