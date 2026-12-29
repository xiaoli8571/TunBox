# Changelog

## Unreleased

## 0.1.1

### Compatibility changes

- Hosts must replace the top-level `profile` and `overlay` in `config.apply` with a `source`. Use `source.whole.path`
  for a file or `source.compose.compose` for a recipe. Move `selection`, `options` and `host` inside that source.
  `config.read`, `profile.build` and `profile.outbounds` are gone. Use `profile.preview` to inspect a recipe's
  outbounds, selected sections or full document. See `schema/api.json` for the request and response formats.
- When a rejected profile triggers the built-in fallback, Concord closes existing client connections and refuses
  new ones. It still answers hijacked DNS queries and can run its own downloads and probes. A standalone core
  that already has a working profile keeps it on a rejected reload.
- DNS overrides and modules replace the entire nameserver list. To keep system DNS, include `system://` in
  `dns.nameserver`. Concord no longer reads `dns.append-system`.
- Tailscale's `dialer-proxy` carries only control and DERP traffic. UDP traffic, including direct peer connections,
  and port mapping requests leave from the device.
- Concord rejects more mistyped profile fields. WebSocket nodes with TLS ignore `reality-opts`. SOCKS5 nodes
  with a username offer only password authentication.

### Features

- Build a profile from a recipe (see `docs/usage.md`) with `concord run --compose`
  or a file whose only top-level key is `compose`. Scripts see the original profile. Concord then applies
  source permissions and conditional JSON Pointer patches. The `fill` operation supplies defaults for missing
  keys and preserves explicit nulls. Outbound references can name fallbacks.
- Set `host-effects: false` to disable TUN, the controller, custom listeners, tailnet inbound ports, DNS listening
  and system clock updates. Ordinary proxy ports remain available.
- Hosts can replay the last saved configuration with `source.replay` and update a recipe with `config.compose`.
  Saved profiles can contain credentials. With `document: true`, `profile.preview` returns the composed YAML.
  The optional `digest` in preview and apply results is the SHA-256 hash of the profile text alone.
- `concord run` serves a local `external-ui` directory under `/ui/`. Use a dedicated directory under Concord's
  home. Anyone who can reach the controller can read the files without the controller secret.
- On desktop Linux, enable `tun.auto-redirect` with `auto-route` to redirect TCP through nftables or iptables.
  Both support source MAC filters. Route address sets and automatic firewall rules for OpenWrt fw4 and Docker
  require nftables. Concord retries without the table owner flag on Linux 5.10.
- `mesh.tailscale.inbound` forwards selected TCP and UDP ports to loopback. No ports open by default.
  Embedded cores take the port list from the host's `tailscaleInbound` field instead.
- `smart` groups now weigh repeated slow URL tests, dials and TLS first responses when ranking members.
- Provider updates use ETags by default and recheck the cached file before accepting a 304 response.
  The `etag-cache/` directory under Concord's home is reserved for this purpose.
- Hosts can pass a previous `probe.outboundIp` result's `route` as `reuse` for up to 30 minutes. If Concord can
  confirm the route still matches, it returns `reused: true` with an empty body and skips querying the address source.
- Linux x86_64 and arm64 releases now include dynamically linked musl builds with jemalloc. On Alpine, install
  the runtime libraries with `apk add libstdc++ libgcc`.
- Source builds offer iOS and HarmonyOS libraries with Unix socket support for a separate host process.
  The EasyTier outbound requires a separate library built with `cargo xtask dist --easytier`. Default release
  archives omit EasyTier and the mobile libraries.

### Fixes

- Applying a profile over the control connection to `concord run` moves the external controller as SIGHUP does.
  A reload through the controller itself keeps its address.
- After a network change, stale delay checks no longer overwrite newer results. Network resets discard pooled
  gRPC and XHTTP connections. Manually releasing memory keeps active outbound sessions open.
- SOCKS5 listeners report dial failures before acknowledging CONNECT unless sniffing or interception needs
  the client's first bytes. UDP replies go to the latest accepted sender.
- OpenVPN accepts X.509 v1 and v2 client certificates. QUIC clients can retry with new ECH settings after
  verifying the server's certificate for the public name. The Firefox and Safari TLS fingerprints are updated.
- Intercepted connections use the sniffed hostname. QUIC blocking for interception happens after sniffing.
- System hosts entries and aliases match with or without a trailing dot. On macOS, Concord excludes its own
  TUN DNS servers from system upstreams. A DNS-over-HTTPS query on a pooled connection is retried only if unanswered.
- Linux `auto-route` works on kernels without IPv6. The Linux x86_64 binary and its Tailscale library run
  on CPUs without AVX again.
- Profile filters correctly parse literal characters in regular expression character classes.
- A download that fails while writing a temporary file closes it before reporting the error.

## 0.1.0

### Features

- First release. The [README](README.md) describes what Concord does, the platforms it runs on and how to download
  and verify it.
