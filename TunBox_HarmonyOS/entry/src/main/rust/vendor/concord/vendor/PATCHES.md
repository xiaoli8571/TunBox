# Vendored crates

Each crate here is the crates.io release named below with the listed changes, wired in through `[patch.crates-io]` in
the workspace `Cargo.toml`. Every source change carries a `Concord:` comment. To upgrade, unpack the new release, replay
the changes below, and compare against the registry copy:

```sh
diff -r ~/.cargo/registry/src/index.crates.io-*/shadowsocks-1.25.0 vendor/shadowsocks
```

A change to a vendored crate adds its entry here in the same commit. Each bullet that opens with backticked paths
lists files that differ from the release, a path relative to the crate, a trailing part of the bullet's first path, or
a directory ending in `/`. `vendor/UPSTREAM.sha256` holds the SHA-256 of every file in each pinned package as cargo
unpacks it, and xtask's `vendor_patches` test (part of `cargo test --workspace`) fails when a file differs without a
bullet or a bullet names a file that does not differ. An upgrade regenerates the manifest from the new release:

```sh
cd ~/.cargo/registry/src/index.crates.io-*/shadowsocks-1.25.0 &&
  find . -type f ! -name .cargo-ok | LC_ALL=C sort | xargs shasum -a 256 | sed 's#  \./#  shadowsocks/#'
```

### Upstream route

Concord does not send these changes upstream for now, so the vendored copies stay; a row's Route says what a
proposal would carry if that changes. A row's status is what this file records; check the tracker before acting
on it. When upstream releases the change: drop the
crate's directory, its `[patch.crates-io]` entry and its lines in `UPSTREAM.sha256`, and the section below.

| Crate | Change | Upstream | Route |
|---|---|---|---|
| boring | Read-only `SslRef` record-layer accessors | None | None planned: the change stays in the vendored copy |
| cpufeatures | Runtime CPU feature detection on Windows aarch64 through `IsProcessorFeaturePresent` | RustCrypto/utils#1124 (open); none as of 0.3.2 or `master` `2fc6c859c8ae` | PR to RustCrypto/utils with the std-agreement test; drop the copy once a release detects Windows on aarch64 |
| h3 | Bound frame and DATA read-ahead | hyperium/h3#344, `c916ed5a` (frame headers); #328 and #386 are related | Backport #344; propose the DATA-body extension to hyperium/h3 |
| h3 | Opt-in draft-00 datagram SETTINGS for WARP | None | Propose the default-off client builder switch to hyperium/h3 |
| h3 | Discard unknown frames as they arrive; bound HEADERS and SETTINGS before buffering | None; quic-go bounds both (`http3/frames.go:134`, `:182`) | Propose to hyperium/h3 with the decoder tests |
| h3 | Fix 0.0.8 rustc warnings under current toolchains | hyperium/h3#318, `18df8ceb` (on master, unreleased) | Backport #318; drop once upgrading past a release that includes it |
| h3 | QPACK Huffman-codes a string only when that is shorter | None as of 0.0.8 | PR to hyperium/h3 citing Chromium's QPACK encoder and quic-go's, which both choose so |
| h3 | `client::Builder::open_qpack_streams`, `grease_control_only`, `priority_update` | None | None planned: only the NaiveProxy outbound's fingerprint uses them |
| h3 | `quic::SendStream::poll_acked` and `RequestStream::poll_acked` | None | Propose with the quinn change, as a way to reset a request without losing its last writes |
| h3 | Ordinary CONNECT carries no `:scheme` or `:path` | None as of 0.0.8 | Bug-fix PR to hyperium/h3 citing RFC 9114 §4.4 |
| h3 | `ext::Protocol::CF_CONNECT_IP` | None | None planned: only the WARP MASQUE client uses it |
| h3 | Opt-in omission of disabled extension settings | None | None planned: only the MASQUE client's SETTINGS use it |
| h3 | Read WARP's draft-00 datagram setting as the peer's datagram support | None | None planned: only WARP sends the draft-00 setting |
| h3 | `client::Connection::poll_peer_datagrams` | None | Propose to hyperium/h3 with the MASQUE CONNECT-IP use |
| h3-quinn | Public `SendStream::new` and `RecvStream::new` | None | Propose to hyperium/h3 |
| h3-quinn | `SendStream::poll_acked` over quinn's | None | With the h3 change |
| h3-quinn | `RecvStream` keeps its quinn stream while a read waits, so `stop_sending` and `recv_id` do not panic | None | Issue and PR to hyperium/h3 with the NaiveProxy stop-while-reading test |
| gotatun | Deliver already-ready encrypted IP packets to the bounded UDP queue together | None yet | Propose the batch handoff to mullvad/gotatun |
| gotatun | Build on the RustCrypto and rand releases the workspace uses | None yet | Propose the dependency update to mullvad/gotatun |
| h2 | The split handshake sends its preface, SETTINGS and WINDOW_UPDATE in one write | None | None planned: only the NaiveProxy outbound's fingerprint uses it |
| h2 | Ignore DATA and HEADERS on forgotten client streams | None as of 0.4.20 | Issue and PR to hyperium/h2 with the delayed-DATA-after-reset transport test |
| h2 | Opt-in split-I/O client direct DATA writes | None as of 0.4.20 | Propose internal `CodecRead`/`CodecWrite` split and a flush-coupled backpressure hook to hyperium/h2; full split-transport direct-write API: none planned unless upstream asks |
| h2 | `SendStream::poll_drained` before a reset | None as of 0.4.20 | Propose to hyperium/h2 with the NaiveProxy tunnel-close transport test |
| h2 | Request priority through `ext::StreamPriority` | None | None planned: only the NaiveProxy outbound's fingerprint uses it |
| h2 | Huffman-code a string only when that is shorter | None as of 0.4.20 | PR to hyperium/h2 citing Go's hpack, Chromium's encoder and nghttp2, which all choose so |
| h2 | `client::Builder::index_pseudo_headers` | None | None planned: only the NaiveProxy outbound's fingerprint uses it |
| h2 | `SendStream::send_reset_padded` | None | None planned: only the NaiveProxy outbound's fingerprint uses it |
| h2 | `SendStream::reset_handle` | None as of 0.4.20 | Propose to hyperium/h2 with the h2mux open-deadline tests: a request's owner cancels it while the body writer holds the `SendStream` |
| mio | High-resolution timed waits on Windows | None | PR to tokio-rs/mio, citing Go's default poller path |
| mio | Overlapped `ConnectEx` over `mio`'s IOCP on Windows | None | PR to tokio-rs/mio, citing Go 1.27.3 `net/fd_windows.go:122-185` |
| mio | Avoid double `Arc::forget` on immediate `NamedPipe` continuation writes | None as of 1.2.4 | Bug-fix PR to tokio-rs/mio |
| mio | Pass `&mut [MaybeUninit<u8>]` spare capacity to `NamedPipe` `read_overlapped` | None as of 1.2.4 | Bug-fix PR to tokio-rs/mio |
| mio | Completion keys carry their source, a stranger's packet on a handle mio holds is dropped unread, and the owner of a key's memory leaves the port before freeing it | None as of 1.2.4 | Bug-fix PR to tokio-rs/mio |
| mio | `NamedPipe` counts as registered only once the port took the handle, owns its connect packet by what the call returned, posts readiness only to a live selector, and gives the next client nothing of the one `disconnect` ended | None as of 1.2.4 | Bug-fix PR to tokio-rs/mio |
| mio | Nanosecond timed waits through `epoll_pwait2` on Linux | None | PR to tokio-rs/mio |
| mio | A Windows waitable handle as an event source | None | PR to tokio-rs/mio with the tokio row |
| quinn | `MAX_TRANSMIT_DATAGRAMS` 80 (`MAX_TRANSMIT_SEGMENTS` stays at upstream's 10) | n0-computer/noq#636 (noq) | Propose raising the driver pass limit to quinn-rs/quinn with the bulk-upload yield and context-switch measurement |
| quinn | Stamp each received batch with its own read time | None; quinn `main` `8fe66c3` passes one `now` | PR with `crates/proxy/tests/quinn_recv_time.rs` as the regression |
| quinn | Lease receive scratch for a socket poll instead of an endpoint lifetime | None | Propose to quinn-rs/quinn with the endpoint sharing regression and receive-buffer lease contracts |
| quinn | A connection whose driver has ended lets go of its socket | None | Propose to quinn-rs/quinn with the release contract of `crates/quic/src/release.rs` |
| quinn | Hold one UDP_GRO socket for the process so per-connection sockets do not flip the kernel's encapsulation static keys | None | Propose to quinn-rs/quinn, or to quinn-udp where `UdpSocketState::new` sets UDP_GRO |
| quinn | `SendStream::poll_acked` | None | Propose to quinn-rs/quinn with the quinn-proto change and the `quinn_pto.rs` contracts |
| quinn | Public `RecvStream::poll_read_chunk` | None | Propose with the h3-quinn change; quinn's `read_chunk` future already wraps it |
| quinn | Read-only `Incoming::initial_src_cid` | None as of 0.11.12 (`quinn/src/incoming.rs:98-100` exposes only `orig_dst_cid`) | Propose with the `quinn-proto` `Incoming::initial_src_cid` accessor |
| quinn-proto | `send_quantum`, `on_packet_lost`, `min_pacing_delay` and explicit-rate pacing | quinn-rs/quinn#2481; merged as noq#611 | Follow #2481. `min_pacing_delay` is Concord's own addition and needs its own proposal; the pacer changes cannot move into `quic/src/congestion.rs` while the controller API lacks these hooks |
| quinn-proto | Requeue unacknowledged STREAM data on a PTO; withdraw acknowledged copies | None; quinn `main` `765abecf` requeues only control frames | PR with the recovery contracts of `crates/proxy/tests/quinn_pto.rs` |
| quinn-proto | `SendStream::wait_acked` and `StreamEvent::Acked` | None | With the quinn change |
| quinn-proto | A DATAGRAM-only packet does not bundle a pending ACK | None | PR citing quic-go's default path and the `quinn_pto.rs` ACK contracts |
| quinn-proto | `ControllerFactory::build_migrated` and `PathData::migrated` | None | Propose to quinn-rs/quinn alongside the controller hooks so migration can carry state without changing `PathData::reset` |
| quinn-proto | Reject a STREAM FIN below already-received offsets and unify final-size checks | quinn-rs/quinn `abd6dc645d` (on main, unreleased) | Backport `abd6dc645d`; drop once upgrading past a release that includes it |
| quinn-proto | Accept wide-encoded numeric transport parameters; reject duplicate `grease_quic_bit`, `min_ack_delay`, and ignored/unknown IDs | quinn-rs/quinn `48854d4863`, `fbc8fa252a` (on main, unreleased); unknown IDs not yet upstream | Backport `48854d4863` and `fbc8fa252a`; propose duplicate unknown-ID rejection citing RFC 9000 §7.4 |
| quinn-proto | Enforce the full RFC 9000 §12.4/§12.5 0-RTT frame permission table | quinn-rs/quinn `e7779a461b` (on main, unreleased) | Backport `e7779a461b`; drop once upgrading past a release that includes it |
| quinn-proto | Accept matching `PATH_RESPONSE` on any network path (RFC 9000 §8.2.3) | None as of `7f612970` | Propose to quinn-rs/quinn with the cross-path validation contract in `crates/quic/tests/quinn_rfc.rs` |
| quinn-proto | Reject `RETIRE_CONNECTION_ID` for unissued sequence `>= issued` or carrying packet `dst_cid` (RFC 9000 §19.16) | None as of `7f612970` | Propose to quinn-rs/quinn with the retirement contracts in `crates/quic/tests/quinn_rfc.rs` |
| quinn-proto | Reset `pto_count` and `loss_probes` when discarding a packet number space (RFC 9002 §6.2.2, Appendix A.11) | None as of `7f612970` | Propose to quinn-rs/quinn with the key-discard PTO contract in `crates/quic/tests/quinn_rfc.rs` |
| quinn-proto | Check 62-bit packet payload length, Initial token length, and ACK range count in `u64` before narrowing to `usize` | None as of `7f612970` | Propose to quinn-rs/quinn for 32-bit target safety |
| quinn-proto | Per-packet BBR delivery-rate sampling, explicit pacing with a 4 ms burst, first-sample `min_rtt` initialization and 10 s expiry, and protocol-specific quiescence and application-limited rules | None as of `7f612970` | Propose to quinn-rs/quinn citing Google quiche `bbr_sender.cc`, mihomo `bbr_sender.go`, `bandwidth_sampler.go`, `pacer.go:12,53-58`, sing-quic `bandwidth_sampler.go`, and RFC 9002 §6.3 |
| quinn-proto | Bound stock BBR's Startup window: grow only below the target, scale the sample-less target by the gain, and add no ACK-aggregation excess in Startup; cap the window at 20000 packets | None as of 0.11.19 | Bug-fix PR to quinn-rs/quinn citing mihomo `congestion_v2/bbr_sender.go:922-951` and sing-quic `congestion_meta2/bbr_sender.go:920-949` |
| quinn-proto | BBR's windowed max filter replaces its second and third choices by value and by their own age | None as of 0.11.19 | Bug-fix PR to quinn-rs/quinn citing mihomo `congestion_v2/windowed_filter.go:102-149` and sing-quic `congestion_meta2/windowed_filter.go:104-151` |
| quinn-proto | `BbrTuning`: per-profile gains and Startup rules for `BbrConfig`, with `standard` default aligned to mihomo and sing-quic (2.0 Startup window gain, `drain_to_target` off) | None as of 0.11.19 | Propose to quinn-rs/quinn citing the profiles of mihomo `congestion_v2/bbr_sender.go:139-147` and sing-quic `congestion_meta2/bbr_sender.go:123-131` |
| quinn-proto | Decouple `TransportConfig::max_datagram_frame_size` from `datagram_receive_buffer_size` (clamped to window), enforce exact wire frame length with `PROTOCOL_VIOLATION`, and reject sending when peer `max_datagram_frame_size < 2` (RFC 9221 §3) | None as of `7f612970` | Propose to quinn-rs/quinn with the DATAGRAM frame-limit and send-bound contracts in `crates/quic/tests/quinn_rfc.rs` |
| quinn-proto | Credit a datagram's anti-amplification bytes only to the path it came from, the whole datagram, measured before decryption; send an off-path PATH_RESPONSE under its destination's limit and outside the current path's recovery state | None | Propose to quinn-rs/quinn with the cross-address and off-path contracts in `crates/quic/tests/quinn_rfc.rs` (RFC 9000 §8.1, §8.2.2, §9.3.1) |
| quinn-proto | Reason about RTT, loss and congestion only from acknowledged packets that have a record, apart from the largest number the peer acknowledged, which orders ECN feedback with or without counts | None | Propose with the mixed-ACK contract in `crates/quic/tests/quinn_rfc.rs` (RFC 9000 §9.4, RFC 9002 §5.1) |
| quinn-proto | Probe Application Data only once the handshake is confirmed, and confirm it on an ACK of a 1-RTT packet | None | Propose with the PTO contracts in `crates/quic/tests/quinn_rfc.rs` (RFC 9002 §6.2.1, RFC 9001 §4.1.2) |
| quinn-proto | Take the assembler's unique-byte bound in `u64` before narrowing | None | Small bug-fix PR for 32-bit targets |
| quinn-proto | Read-only `Incoming::initial_src_cid` | None as of 0.11.19 (`quinn-proto/src/endpoint.rs:1224-1228` exposes only `orig_dst_cid`) | Propose to quinn-rs/quinn alongside `quinn::Incoming::initial_src_cid` |
| quinn-proto | Handshake error hook on the client config | None | PR keeping the TLS backend's error as the source of the crypto `TransportError`; withdraw the hook with it |
| rustls | Check that a buffered client can be exported to the record engine | None | PR adding the eligibility check next to rustls's kernel-TLS export |
| rustls | Verifier entry for the handshake of a rejected ECH offer | None | PR adding the defaulted method to `ServerCertVerifier` |
| rustls | Test-only server option that answers an ECH offer with `retry_configs` | None | Dropped once rustls servers support ECH; a test fixture is not proposed on its own |
| shadowsocks | Zero AEAD-2022 UDP padding in both directions | None | Local patch for the UDP interop fixtures |
| shadowsocks | Zero the AEAD-2022 request padding | None | Small bug-fix PR first: the padding was uninitialized memory |
| shadowsocks | Send the first write over as many chunks as it needs | None | Bug-fix PR |
| shadowsocks | AEAD-2022 padding of 1 to 900 bytes under 900-byte payloads | None | PR citing sing-shadowsocks |
| shadowsocks | `set_clock`; split halves; owned in-place writes | None | Last, as one design discussion: the largest and most Concord-specific |
| shadowsocks | `ProxyClientStream::from_stream_with_key` | None | Small API PR: `from_stream` reads only the method and the two keys of its `ServerConfig` |
| tailscale | `Manager.SetConfigHook`, and `QueryTailnet` on `Manager` and `Resolver` | None | Propose an effective-DNS observer hook and a no-default tailnet query path to SagerNet/tailscale |
| tailscale | `Server.Logout` on the node's own `LocalBackend` | None | None planned: the LocalAPI path suits upstream's own callers |
| tailscale | Control errors wrap their causes with `%w` | None | Small PR to SagerNet/tailscale |
| tailscale | `ts_omit_netstack` leaves gVisor out of `tsnet` | None | None planned: only a host with its own stack can use it |
| tailscale | `Server.TailnetDial`, `Server.ServePeerAPI` and a fixed PeerAPI port for a host with its own stack | None | Propose to SagerNet/tailscale with the netstack tag |
| tailscale | At most 256 of peers' DNS queries in flight | None | Bug-fix PR to SagerNet/tailscale: `HandlePeerDNSQuery` takes the bound `Manager.query` puts on local queries |
| tailscale | `Server.HostLogin` | None | None planned: only a host that requests logins itself needs it |
| tailscale | `Server.WithholdAuthKey` | None | None planned: only a host that lets its user take the login over from a configured key needs it |
| tailscale | Restore the cached state key on a failed file write | None | Bug-fix PR to SagerNet/tailscale so a retry reaches disk |
| tailscale | `Server.PortMapDialer` | None | Propose to SagerNet/tailscale beside `Dialer` |
| tailscale | Bound the UPnP mapping release | None | Bug-fix PR to tailscale/tailscale with a gateway that never answers |
| tailscale | UPnP requests stay on the gateway with `PortMapDialer` | None | Propose to SagerNet/tailscale with `Server.PortMapDialer` |
| tailscale | UPnP SOAP requests use the port mapper's client | None | Bug-fix PR to SagerNet/tailscale with a gateway whose control URL is on another host |
| tailscale | DERP is dialed with `Server.Dialer` | None | Bug-fix PR to SagerNet/tailscale: control already dials with it |
| tailscale | Control transports take their proxy from the `useproxy` hook alone | None | Bug-fix PR to tailscale/tailscale: `ts_omit_useproxy` should leave no environment proxy behind |
| tailscale | Resolver UDP sockets open with `Server.ListenPacketFunc` | None | Bug-fix PR to SagerNet/tailscale: magicsock already opens with it |
| tailscale | A user dial without a route table uses the system dialer | None | Bug-fix PR to SagerNet/tailscale: the branch with a route table already does |
| tailscale | `Server.ExtraRootCAs` | None | Propose to SagerNet/tailscale beside `tsd.System.ExtraRootCAs` |
| tokio | Notify peer workers only after `transition_from_parked` removes self from `idle.sleepers` | None | Bug-fix PR |
| tokio | Check pending queues in `transition_worker_from_searching` before waking a parked worker | None | Bug-fix PR |
| tokio | Notify peer workers on `yield_now` only when `should_notify_others()` is true | None | Bug-fix PR |
| tokio | Fire traditional wheel timers at their nanosecond deadline instead of rounding up to the next millisecond | None | Propose to tokio-rs/tokio |
| tokio | Use `mio`'s overlapped `ConnectEx` for Windows TCP connects | None | Propose to tokio-rs/tokio alongside the `mio` `ConnectEx` hook, citing Go 1.27.3 `net/fd_windows.go:122-185` |
| tokio | Wait for a Windows waitable handle on the I/O driver | None | Propose to tokio-rs/tokio with the mio row |
| tun-rs | `AsyncDevice::into_sync` keeps the owned device | None | PR to tun-rs |
| tun-rs | `AsyncDevice::poll_read_with` on macOS runs a caller's read under the device's readiness | None | PR to tun-rs |
| tun-rs | wintun reads wait on tokio's I/O driver instead of a blocking thread | None | PR to tun-rs after the tokio row is released |
| tun-rs | A wintun adapter's requested GUID follows the name of each create attempt | None | PR to tun-rs |

### Need and proof

One row for each change above, with the same Crate and Change. Fixes is the problem and its finding number;
Serves is what a user sees and what measured it; Numbers gives each constant's source, as (A) a specification, (B) a
reference `file:line`, (C) the mechanism, or measured with the run, and says so where a source is missing. Proof
names tests as `path::function` or a path and opens with what they show. Reverted: they failed with only that change
reverted, on the macOS host unless the row names the machine and run. API: the change is an interface Concord calls,
so reverting it does not compile, and the tests show the behaviour through it. Covered: the tests run the changed
code, but no run has reverted the change to watch them fail. A row says which of its tests were not run reverted,
and a row that holds several fixes says which fix each revert or mutation took away and which it did not;
`none:` and the reason stand where no test can tell. xtask's `vendor_patches` test checks that every change has one row and that each test and file it names exists.

| Crate | Change | Fixes | Serves | Numbers | Proof |
|---|---|---|---|---|---|
| boring | Read-only `SslRef` record-layer accessors | concord-tls needs a finished BoringSSL session's sequences, pending state and key block once per connection; the release has no safe accessor | BoringSSL-backed TLS nodes reach the native record engine without `unsafe` | none | API: `crates/tls/src/tests/boring_handoff.rs::record_sequences_count_the_records_each_side_sent_and_read`, `crates/tls/src/tests/boring_handoff.rs::a_tls12_key_block_is_sized_by_its_suite_and_shared_by_both_ends` |
| cpufeatures | Runtime CPU feature detection on Windows aarch64 through `IsProcessorFeaturePresent` | The release answers `false` for every feature there, so `aes`, `polyval`, `sha1`, `sha2` and `keccak` run their software backends on a CPU that has the instructions | Shadowsocks and SSR AES stream ciphers, SS AES-CCM and GCM-SIV, SS-2022 UDP headers and VLESS encryption on Windows on Arm run on the AES instructions. Windows 11 ARM64 VM, microbenchmark of `aes` and `shadowsocks-crypto`, medians of 5 rounds, release against patched: AES-128 single block 126.8 to 8.5 ns, aes-128-ctr 325 to 13324 MB/s, aes-256-cfb 58 to 796 MB/s (Go 1.27.3: 8.2 ns, 13562 and 1117 MB/s) | Processor feature numbers 30, 64 and 65: (B) Go 1.27.3 `internal/cpu/cpu_windows.go:10-14`, used at `internal/cpu/cpu_arm64_windows.go:16-24`; Rust 1.100 `std_detect/src/detect/os/windows/aarch64.rs` maps `aes`, `sha2` and `sha3` to the same ones | Reverted: `vendor/cpufeatures/src/aarch64.rs::windows_detection_answers_as_std_does` fails with the detection reverted, on a Windows 11 ARM64 VM |
| h3 | Bound frame and DATA read-ahead | Upstream polls QUIC before draining bytes it already holds, so read-ahead piles up unconsumed chunks and cursor walks go quadratic; a truncated finite DATA frame read as a clean end of stream (RFC 9114 §7.1) | Bounded memory and CPU on HTTP/3 downloads (xhttp over HTTP/3, MASQUE, the NaiveProxy outbound); a cut DATA frame is an error, not a silently short body. No measurement of the accumulation | none | Reverted, fix by fix: polling QUIC before draining the bytes already held (mutation m-poll-first) turned `crates/proxy/tests/h3_read_ahead.rs::h3_small_data_frames_do_not_accumulate_unconsumed_transport_chunks` and `crates/proxy/tests/h3_read_ahead.rs::h3_fragmented_data_frames_drain_buffered_bytes_before_reading_more` red; reading a cut DATA frame as a clean end (m-clean-end, upstream's own arm) turned `crates/proxy/tests/h3_read_ahead.rs::h3_truncated_data_payload_is_rejected_after_buffered_bytes` red |
| h3 | Opt-in draft-00 datagram SETTINGS for WARP | Cloudflare WARP's MASQUE peer reads datagram support from the draft-00 setting, which stock h3 never sends | MASQUE CONNECT-IP to WARP. Live WARP is not measured | Setting `0x276` = 1: draft-ietf-masque-h3-datagram-00 (A) | API: `crates/proxy/tests/h3_settings.rs::h3_settings_legacy_switch_adds_the_exact_warp_setting_bytes`, `crates/proxy/tests/h3_settings.rs::h3_settings_without_legacy_match_unpatched_upstream_bytes` |
| h3 | Discard unknown frames as they arrive; bound HEADERS and SETTINGS before buffering | An unauthenticated peer could make a Hysteria 2 listener buffer one frame as long as a varint allows | Hysteria 2 listener memory under hostile peers; an over-long request header block gets 431 and the connection stays | SETTINGS cap 8 KiB: quic-go `http3/frames.go:182` (B); HEADERS limit is the caller's `max_field_section_size` (quic-go `http3/frames.go:134`, `server_conn.go:123-129`, B) | Reverted, fix by fix: discarding unknown frames as they arrive (m-unknown-buffered) turned `vendor/h3/src/frame.rs::unknown_frame_is_discarded_as_it_arrives` red; the SETTINGS cap (m-settings-cap) and the HEADERS bound (m-headers-limit) each turned `vendor/h3/src/frame.rs::a_long_headers_or_settings_frame_is_refused_from_its_header` red, both run through xtask test-vendor; refusing an over-long header block from its length (m-431) turned `crates/proxy/src/server/hysteria2/tests.rs::a_header_block_over_the_limit_is_refused_from_its_length_and_the_connection_stays` red |
| h3 | Fix 0.0.8 rustc warnings under current toolchains | 0.0.8 does not build warning-free on the pinned toolchain, which forced `warnings = "allow"` on the crate | Nothing user-visible: build hygiene, so a real warning in the vendored copy is not hidden | none | none: a compile-time change; dropping it brings back the warnings the workspace denies |
| h3 | QPACK Huffman-codes a string only when that is shorter | Upstream Huffman-codes every literal, even when that is longer than the raw octets | HTTP/3 request bytes match Chromium's and quic-go's: the NaiveProxy outbound's padding value goes raw, as naiveproxy sends it | Rule only (Huffman length >= raw length sends raw), as Chromium's QPACK encoder and quic-go choose | Reverted: `vendor/h3/src/qpack/prefix_string/mod.rs::a_value_huffman_does_not_shorten_goes_raw`, `crates/proxy/src/naive/h3_tests.rs::quic_tunnels_open_and_end_as_naiveproxy_does`; the vendor/h3 test was not run reverted |
| h3 | `client::Builder::open_qpack_streams`, `grease_control_only`, `priority_update` | Upstream's client opens QPACK streams, greases with a stream and request frames and sends no PRIORITY_UPDATE, unlike Chromium | NaiveProxy over HTTP/3 sends the frames naiveproxy `v154.0.8037.49-5` sends, so a server or observer cannot tell it apart by them. No observer that does is known | Grease id `0x1f * N + 0x21`, random 32-bit `N`, payload `N % 4` octets: RFC 9114 §7.2.8 and quiche `HttpEncoder::SerializeGreasingFrame` (A, B); the PRIORITY_UPDATE value comes from the caller | API: `crates/proxy/src/naive/h3_tests.rs::quic_tunnels_open_and_end_as_naiveproxy_does`, `crates/proxy/src/naive/h3_tests.rs::quic_tunnels_opened_together_on_a_connection_out_of_credit_both_open` |
| h3 | `quic::SendStream::poll_acked` and `RequestStream::poll_acked` | A client could not reset a request after its last bytes were acknowledged; a reset abandoned bytes in flight | A NaiveProxy tunnel over HTTP/3 ends with RESET_STREAM as naiveproxy's does without losing its last upload | none | API: `crates/proxy/src/naive/h3_tests.rs::a_quic_tunnel_is_reset_only_once_its_writes_are_acknowledged`, `crates/proxy/src/naive/h3_tests.rs::a_closed_quic_tunnel_sends_its_writes_then_resets_the_stream` |
| h3 | Ordinary CONNECT carries no `:scheme` or `:path` | h3 sends `:scheme` and `:path` on an ordinary CONNECT, which RFC 9114 §4.4 forbids | HTTP/3 CONNECT from the NaiveProxy outbound is accepted by servers that enforce §4.4; no rejecting server is recorded | none | Reverted: `crates/proxy/tests/h3_settings.rs::h3_connect_qpack_omits_scheme_and_path_while_other_requests_match_upstream` |
| h3 | `ext::Protocol::CF_CONNECT_IP` | Cloudflare WARP's extended CONNECT names the `cf-connect-ip` protocol, which h3's `Protocol` cannot carry | MASQUE CONNECT-IP to WARP. Live WARP is not measured | none: the token is WARP's | API: `crates/proxy/tests/h3_settings.rs::h3_cf_connect_ip_is_decoded_from_a_real_request_stream` |
| h3 | Opt-in omission of disabled extension settings | h3 sends disabled extension settings as zeros, where quic-go's MASQUE client leaves them out | MASQUE SETTINGS bytes match quic-go's. No observer that tells them apart is known | none | API: `crates/proxy/tests/h3_settings.rs::h3_settings_omit_disabled_extensions_only_when_opted_in` |
| h3 | Read WARP's draft-00 datagram setting as the peer's datagram support | WARP advertises datagram support only with the draft-00 setting, which h3 does not read | MASQUE CONNECT-IP sees that WARP takes datagrams. Live WARP is not measured | Setting `0x276`: draft-ietf-masque-h3-datagram-00 (A) | Reverted: `crates/proxy/tests/h3_settings.rs::a_peer_with_only_warps_draft_00_datagram_setting_supports_datagrams` |
| h3 | `client::Connection::poll_peer_datagrams` | CONNECT-IP must know the peer's datagram setting before it opens, and h3 exposes the peer's SETTINGS only behind its internal-API feature | MASQUE CONNECT-IP does not open before the peer's datagram support is known | none | API: `crates/proxy/tests/h3_settings.rs::peer_datagram_support_is_answered_from_the_peers_settings_once_they_arrive` |
| h3-quinn | Public `SendStream::new` and `RecvStream::new` | The Hysteria 2 server reads the type a bidirectional stream opens with (`0x401` for TCP, sing-quic `hysteria2/service.go:337-355`) before h3 sees it, so it must build h3 streams itself | Hysteria 2 server serves TCP requests next to HTTP/3 authentication | Stream type `0x401`: sing-quic `hysteria2/service.go:337-355` (A, protocol constant) | API: `crates/proxy/src/server/hysteria2/tests.rs::a_wrong_password_gets_the_404_and_no_tcp_is_served_before_authentication` |
| h3-quinn | `SendStream::poll_acked` over quinn's | h3's `poll_acked` needs a quinn-backed implementation | As the h3 `poll_acked` row | none | API: `crates/proxy/src/naive/h3_tests.rs::a_wait_for_acknowledgements_ends_when_the_peer_stops_the_stream`, `crates/proxy/src/naive/h3_tests.rs::a_wait_for_acknowledgements_ends_when_the_connection_closes` |
| h3-quinn | `RecvStream` keeps its quinn stream while a read waits, so `stop_sending` and `recv_id` do not panic | Upstream empties the stream while a read waits, so `stop_sending` on it unwraps `None` | A NaiveProxy HTTP/3 tunnel that ends while its reader waits does not panic its task | none | API: `crates/proxy/src/naive/h3_tests.rs::a_quic_tunnel_ended_while_its_reader_waits_stops_the_stream_cancelled`; reverted as one block it does not compile, and the behaviour was not reverted on its own |
| gotatun | Deliver already-ready encrypted IP packets to the bounded UDP queue together | Each encrypted packet was queued alone, so the UDP sender fell back to single-packet `sendto` (about 479,000 per GB) instead of `sendmmsg` and GSO | WireGuard bulk transfer: about twice the rate and half the core CPU per GB (Linux arm64 veth to kernel `wg0`), with the receive batching in `crates/proxy`. No phone or WAN run | Batch is the smaller of the channel capacity and the transport's send limit, no free constant; wireguard-go hands batches the same way, metacubex/wireguard-go `a6cecdd7` `device/send.go` (B) | Covered: `vendor/gotatun/src/udp/buffer.rs::ready_groups_keep_family_order_and_packet_backpressure`, run by xtask test-vendor gotatun. Not run reverted: the test calls push_ready and batch_limit, which this change adds, so a plain revert does not compile, and no behaviour mutation (one ready group per packet) was written in this batch |
| gotatun | Build on the RustCrypto and rand releases the workspace uses | The release takes the previous RustCrypto and rand releases, so a Concord build compiled and linked two generations of `aead`, `blake2`, `hmac`, `chacha20poly1305`, `curve25519-dalek`, `x25519-dalek` and `rand_core`, and `deny.toml` carried RUSTSEC-2026-0620 for curve25519-dalek 4.1.3 | Nothing changes on the wire: WireGuard handshakes and TCP and UDP through wireguard-go work as before. No performance run: the same implementations at newer versions | none | Reverted: `xtask/src/lockfile_generations.rs::the_workspace_lockfile_has_one_generation`, `xtask/src/lockfile_generations.rs::the_fuzz_lockfile_has_one_generation` and `xtask/src/lockfile_generations.rs::the_gotatun_test_lockfile_has_one_generation_outside_daita` fail with the crate and its lockfiles on the old releases. The behaviour tests pass on either side of a revert: `crates/proxy/src/wireguard/tests.rs::tcp_echoes_through_the_tunnel`, `crates/proxy/src/wireguard/tests.rs::udp_echoes_through_the_tunnel`, `crates/proxy/src/wireguard/tests.rs::talks_to_wireguard_go` (run against wireguard-go on the macOS host, with and without a preshared key), `vendor/gotatun/src/noise/index_table.rs::test_reuse_on_drop`, and `vendor/gotatun/src/noise/mod.rs::verify_cookie_reply` for the sealed cookie reply (run by xtask test-vendor gotatun, in its mock_instant suite) |
| h2 | The split handshake sends its preface, SETTINGS and WINDOW_UPDATE in one write | The split handshake wrote the preface alone, SETTINGS second and the connection window with the first request | NaiveProxy over HTTP/2 sends its first flight in one write, as naiveproxy and Go do. No observer that tells them apart is known | none | Covered: `crates/transport/src/h2io/tests.rs::split_handshake_writes_preface_settings_and_window_update_at_once`. Not run reverted: this batch did not restore the old behaviour, which wrote the preface first and then flushed SETTINGS, to run the test against it |
| h2 | Ignore DATA and HEADERS on forgotten client streams | The bounded reset history forgets a canceled stream before its in-flight response arrives; the new resets that DATA drew exhausted the local-error budget and the server sent GOAWAY `too_many_internal_resets` | gRPC and other HTTP/2 connections survive many canceled short requests: under a long run of short gRPC connections a few in ten thousand failed before, as commit a604329f5's message records | none: reset-history and local-error limits stay upstream's | Reverted: `crates/transport/src/h2io/tests/cancellation.rs::delayed_headers_and_data_preserve_hpack_credit_and_connection_reuse`, with the row's hunks reverted together, the DATA and the HEADERS arm both |
| h2 | Opt-in split-I/O client direct DATA writes | Upstream accepts DATA into a 400 KiB in-memory send buffer that only the connection task drains, so a write completes before the socket takes it and upload is not coupled to socket backpressure | gRPC (gun) upload on Windows: full-rate collapse closed; 4.53 against Go's 3.24 Gbit/s afterwards, core CPU per GB 39% under Go at 1 Gbit/s (Windows VM, `vmess-grpc-tls` `tcp-up`). Costs Windows `tcp-down` core CPU per GB +5–11% at 1 Gbit/s, open | DATA frame bound `min(len, peer max frame size, peer window)`: RFC 9113 §6.9 and §4.2 (A) | API: `crates/transport/src/h2io/tests/direct_write.rs::split_direct_write_blocks_on_outbound_backpressure_without_buffering_ahead` |
| h2 | `SendStream::poll_drained` before a reset | `send_reset` and a dropped stream discard queued DATA, so a stream ended with RST_STREAM lost its last writes | A NaiveProxy tunnel on a plain HTTP/2 connection sends its last writes before the reset. No outbound opens such a tunnel today: the NaiveProxy outbound uses split I/O, where it is ready at once | none | API: `crates/transport/src/h2io/tests.rs::a_tunnel_without_half_close_sends_its_writes_then_resets_the_stream` |
| h2 | Request priority through `ext::StreamPriority` | Upstream sends no priority on requests and clears request extensions | NaiveProxy over HTTP/2 sends Chromium's CONNECT priority (weight octet 146, `Http2PriorityDependencies`). No observer that tells them apart is known | Weight and dependency come from the caller (captured from naiveproxy `v154.0.8037.49-5`); RFC 9113 §6.2 priority octets (A) | API: `crates/transport/src/h2io/tests.rs::a_request_carries_its_priority_and_raw_values_where_huffman_is_longer` |
| h2 | Huffman-code a string only when that is shorter | Upstream Huffman-codes every literal even when that is longer | HTTP/2 header bytes match Go's, Chromium's and nghttp2's (`CONNECT` goes raw) on every h2 outbound | Rule only, as Go's hpack, Chromium and nghttp2 choose | Reverted: `crates/transport/src/h2io/tests.rs::a_request_carries_its_priority_and_raw_values_where_huffman_is_longer` |
| h2 | `client::Builder::index_pseudo_headers` | Upstream indexes every pseudo-header in the HPACK dynamic table; Chromium indexes `:authority` only (quiche `HpackEncoder::DefaultPolicy`) | NaiveProxy over HTTP/2 encodes headers as Chromium does. No observer that tells them apart is known | none | API: `crates/transport/src/h2io/tests.rs::pseudo_headers_other_than_authority_can_stay_out_of_the_dynamic_table` |
| h2 | `SendStream::send_reset_padded` | Chromium cancels a stream with a padded empty END_STREAM DATA ahead of RST_STREAM; upstream sends the reset alone | NaiveProxy over HTTP/2 cancels as naiveproxy does. No observer that tells them apart is known | 72-octet connection-window floor: Chromium `SpdySession::EnqueueResetStreamFrame` in naiveproxy `v154.0.8037.49-5` (B); padding charged to the stream window too: RFC 9113 §6.9.1 (A) | API: `crates/transport/src/h2io/tests.rs::a_tunnel_sends_a_padded_empty_end_stream_ahead_of_its_reset`, `crates/transport/src/h2io/tests.rs::a_tunnel_with_under_72_octets_of_connection_window_sends_only_its_reset` |
| h2 | `SendStream::reset_handle` | sing-mux h2mux cancels a CONNECT whose response misses its deadline while the writer still holds the `SendStream` (sing-mux `caf09fe3` `h2mux.go:203-235`); upstream resets only through the `SendStream` | sing-mux over HTTP/2: an open that times out resets the peer's stream instead of leaving it open | none: the open deadline lives in `crates/transport` | API: `crates/transport/src/singmux/h2mux.rs::a_stream_left_unpolled_is_reset_at_the_open_timeout` |
| mio | High-resolution timed waits on Windows | `GetQueuedCompletionStatusEx` ends a timed wait on the 15.6 ms system tick, so a timer due in 1 ms fired up to a tick late | Windows timers fire on time without raising the system timer resolution: Hysteria 2 Brutal upload, paced 1 ms between sends, +62% against the release and within 2% of Go (Windows VM, `tcp-up`); no idle wake-ups. Power on a real machine is not measured | `REUSE` 1 ms keeps an armed timer for a deadline less than 1 ms later: measured, re-arming on every wait cost 15–22% more client CPU per `udp-rr` transaction on the Windows VM (`clw_hrt_c2b`, `clw_hrt_c1`), while tokio still rounded deadlines to whole milliseconds; with nanosecond deadlines a repeat that lands microseconds before the armed one re-arms, and the remaining saving is not measured. Timer flag and Windows 10 1803 floor: Go 1.27.3 `runtime/os_windows.go:871-878` (B) | Reverted: `crates/platform/tests/timer_wake.rs::a_timed_poll_ends_before_the_tick_without_an_event`, `crates/platform/tests/timer_wake.rs::a_tokio_sleep_ends_before_the_tick`; Windows only, so the revert ran on the Windows VM as a whole job (clqvend-win-hires-run-r1: both red 3 of 3) |
| mio | Overlapped `ConnectEx` over `mio`'s IOCP on Windows | Non-blocking `connect()` goes through `mswsock!SockAsyncThread`, which with `IOCTL_AFD_POLL` on two or more CPUs stalled concurrent short-lived connects for 40–165 ms (F1563–F1566, F1666, F1667 fixed later in the same code) | Windows TCP connection setup: `trojan-tls` and `ss-aes128` CRR +168% with p99 from 144 ms to 12–18 ms (Windows VM); a refused loopback connect fails at once instead of after SYN retries | Loopback `SIO_TCP_INITIAL_RTO`: no SYN retransmission from Windows 10 build 16299, one before it: Go 1.27.3 `net/fd_windows.go:141-165`, `internal/syscall/windows/version_windows.go:109-115` (B) | Reverted: `vendor/mio/src/sys/windows/connect_ex.rs::finish_succeeds_after_the_event_and_leaves_the_port`, `vendor/mio/src/sys/windows/connect_ex.rs::a_dropped_connect_closes_its_socket_before_its_packet_is_taken`, `vendor/mio/src/sys/windows/connect_ex.rs::loopback_rto_version_threshold_matches_win10_16299`; on the Windows VM in VMIO's run clvmio-win-tests-20, whose mutations of this change turned the first test red (m4) and the second (m19); the third checks only the baseline's four Windows version cases, and no mutation targeted it |
| mio | Avoid double `Arc::forget` on immediate `NamedPipe` continuation writes | Upstream forgot a second `Arc<Inner>` after a continuation write that completed at once, leaking the pipe handle, its buffers and its port association every time (F160) | Concord's Windows IPC pipe does not leak a handle per partial write | none | Reverted: `vendor/mio/src/sys/windows/named_pipe.rs::schedule_write_immediate_completion_does_not_leak_inner_arc`; on the Windows VM (clqvend-win-forget-r1), where the test process aborted |
| mio | Pass `&mut [MaybeUninit<u8>]` spare capacity to `NamedPipe` `read_overlapped` | Upstream builds a `&mut [u8]` over uninitialized capacity, which is undefined behaviour, and sets the length without a bound | Soundness of Windows pipe reads; nothing measurable | none | Covered: `vendor/mio/src/sys/windows/named_pipe.rs::read_overlapped_fills_maybe_uninit_spare_capacity_and_sets_len_on_completion`, Windows only. Not run reverted: the test passes a MaybeUninit slice, so the revert to a u8 slice does not compile (the test says so); the undefined behaviour the change removes reads the same bytes in practice, so no run-time check tells the two apart |
| mio | Completion keys carry their source, a stranger's packet on a handle mio holds is dropped unread, and the owner of a key's memory leaves the port before freeing it | Upstream calls the callback it reads from any odd key's `OVERLAPPED`, so another party's I/O on a handle mio holds was run as mio's own; a 32-bit key wrap collided with ConnectEx's key (F1249, F1563) | Memory safety of the Windows poller when a handle mio holds is shared; Concord creates its own sockets, so the case needs an imported, duplicated handle | Key tags are the two low bits, free because every keyed object is at least 4-byte aligned (C) | Reverted on the Windows VM in VMIO's run clvmio-win-tests-20, fix by fix: a stranger's packet dropped unread, m12 on `vendor/mio/src/sys/windows/named_pipe.rs::a_packet_that_is_not_the_pipes_is_dropped_unread` and m7 on `vendor/mio/src/sys/windows/connect_ex.rs::a_packet_that_is_not_this_operations_is_dropped_unread`; a key's owner leaving the port before freeing it, m18 on `vendor/mio/src/sys/windows/named_pipe.rs::a_pipe_that_is_gone_has_left_the_port_for_the_other_handles_to_it`; a key that carries its source so a wrapped 32-bit key is not taken for ConnectEx's, m16 on `vendor/mio/src/sys/windows/connect_ex.rs::a_connect_exs_key_is_not_taken_for_a_pipes` |
| mio | `NamedPipe` counts as registered only once the port took the handle, owns its connect packet by what the call returned, posts readiness only to a live selector, and gives the next client nothing of the one `disconnect` ended | Upstream treats a refused handle as registered, reclaims connect references for packets that never come, posts into a dead selector, and hands the next client of a pipe instance the previous client's bytes, end of file or errors (F1600, F1667, F1695, F1720, F1731, F1735) | Concord's Windows IPC: one host connection never reads another's data or error, and a pipe does not hang or leak when its runtime goes | none | Reverted on the Windows VM in VMIO's run clvmio-win-tests-20, fix by fix: registered only once the port took the handle, m10 on `vendor/mio/src/sys/windows/named_pipe.rs::a_handle_the_port_refused_is_not_registered`; the connect packet owned by what the call returned, m20 on `vendor/mio/src/sys/windows/named_pipe.rs::a_pipe_that_skips_its_packet_on_success_is_refused` and m21 on `vendor/mio/src/sys/windows/named_pipe.rs::a_connect_to_a_pipe_that_has_its_client_needs_no_packet`; readiness posted only to a live selector, m24 and m25 on `vendor/mio/src/sys/windows/named_pipe.rs::a_pipe_whose_selector_is_gone_starts_no_io`; nothing of the last client for the next, m31 on `vendor/mio/src/sys/windows/named_pipe.rs::what_the_last_client_left_unread_is_not_the_next_clients`, with m32 to m40 red on the other disconnect paths, in tests this row does not name |
| mio | Nanosecond timed waits through `epoll_pwait2` on Linux | `epoll_wait` takes milliseconds, so a timed wait rounds up to the next whole millisecond | With the tokio wheel row, a Linux timer fires within its millisecond instead of up to 1 ms late. Only benchmark `tcp-rr` p50 against Go measured it (Linux VM, XHTTP packet-up), jointly with the tokio row; Android and OHOS keep `epoll_wait` | Kernel `__kernel_timespec` ABI; falls back to `epoll_wait` on `ENOSYS` or `EPERM` (C) | Reverted: `crates/platform/tests/timer_deadline.rs::a_timed_poll_waits_for_less_than_a_rounded_up_millisecond`; on the Linux VM when F473 was fixed (5 of 5), not again in this batch |
| mio | A Windows waitable handle as an event source | Nothing could wait for a handle on the poller, so a wait on one took a thread of its own and a hand-off back | As the tun-rs wintun row, which is its one caller | none | Reverted, fix by fix, on the Windows 11 ARM64 VM (run wtx-wintest-1): leaving a signal that was already there to a packet that was cancelled (m1-already-signaled) turned `crates/platform/tests/handle_wait.rs::a_signal_set_before_the_wait_is_not_lost` red; a delivery that leaves the wait armed (m2-stays-armed) turned `crates/platform/tests/handle_wait.rs::every_signal_after_a_wait_wakes_it` red; no cancel (m4-no-cancel) turned `crates/platform/tests/handle_wait.rs::a_dropped_wait_leaves_the_next_signal_alone` and `crates/platform/tests/handle_wait.rs::dropping_an_armed_wait_releases_it` red; a cancel that keeps the association's reference (m5-reference-kept) turned `crates/platform/tests/handle_wait.rs::dropping_an_armed_wait_releases_it` red |
| quinn | `MAX_TRANSMIT_DATAGRAMS` 80 (`MAX_TRANSMIT_SEGMENTS` stays at upstream's 10) | With 20, a bulk upload's connection driver yields every 20 datagrams just after waking the relay writer into Tokio's LIFO slot, so a peer worker is woken and the upload pays a context switch per 20 packets | Hysteria 2 and TUIC `tcp-up` on a Linux arm64 loopback bench: 20 instead of 80 is −6.9% throughput, +15% core CPU per GB, 38 against 20 context switches per MB (six alternating rounds). No WAN, phone or Windows measurement | 80 is the value proposed in n0-computer/noq#636, a project outside the reference list, with no derivation; only the 80-against-20 bench supports it (measured, B missing). The effect depends on the vendored tokio yield row: 20 was restored once and reverted a day later | none: no test fails with 20; only the bench shows it |
| quinn | Stamp each received batch with its own read time | The endpoint stamped every datagram of a receive cycle with the time the driver woke, so a late ACK predated its packet, RTT samples saturated to zero and BBR's delivery rate grew without bound | Correct RTT and congestion-control input on every Quinn connection (TUIC, Hysteria, Hysteria 2, ShadowQUIC, DoQ, DoH3); throughput runs tie with `main` | Per-batch stamp equals quic-go's per-packet stamp up to the call's own duration: quic-go `sys_conn_oob.go:406` (B) | Reverted: `crates/proxy/tests/quinn_recv_time.rs::a_batch_is_stamped_when_it_is_read` |
| quinn | Lease receive scratch for a socket poll instead of an endpoint lifetime | Every endpoint, closing ones included, kept a full batch-by-GRO receive scratch for life, so a client with one endpoint per connection (XHTTP over HTTP/3 stream-one) peaked near 1 GiB | Peak memory with many QUIC endpoints; one cached scratch per polling thread, no measurable CPU cost | Scratch length is upstream's: on Linux with UDP GRO, 1472-byte payload (quinn-proto's default, which Concord keeps) × 64 GRO segments (quinn-udp's `UDP_GRO_CNT_MAX`) × a 32-datagram batch = 3,014,656 bytes, 2.875 MiB per polling thread (C); each polling OS thread keeps one cached scratch because Quinn copies datagrams into owned buffers before dispatch, and a receive that re-enters on the same thread borrows another for its duration, so this length is not a bound on a thread's peak (C) | Reverted: `crates/quic/src/receive_scratch_tests.rs::endpoints_on_one_poller_share_receive_scratch_at_full_batch_capacity`, `vendor/quinn/src/endpoint/recv_buffer.rs::reentrant_receives_have_independent_storage_and_return_one_buffer`; the vendor/quinn test was not run reverted |
| quinn | A connection whose driver has ended lets go of its socket | A connection kept its endpoint's socket until its last handle went, and a server hands handles to work that outlives it, so a listener stopped by a reload kept its port | Hysteria 2, TUIC and ShadowQUIC listeners rebind their port after a reload | none | Reverted: `crates/quic/src/release.rs::a_drained_connection_kept_by_a_handle_frees_the_port`, `crates/proxy/src/server/tuic.rs::a_stopped_listener_frees_its_port_while_a_udp_reply_is_kept`; the second was not run reverted |
| quinn | Hold one UDP_GRO socket for the process so per-connection sockets do not flip the kernel's encapsulation static keys | Each UDP_GRO socket moves the kernel's UDP-encapsulation static keys between 0 and 1, which patches kernel text and interrupts every CPU, on every QUIC connection's open and close | XHTTP over HTTP/3 stream-one on Linux: −22% CPU per connection, −20% p50, +20% connections per second (Linux arm64 VM). Android not measured | One socket, no constant; quic-go never sets UDP_GRO (C) | Reverted: `crates/proxy/tests/quinn_gro_key.rs::wrapping_sockets_holds_exactly_one_self_connected_socket`; on the Linux VM (clqvend-gro-r1) |
| quinn | `SendStream::poll_acked` | The NaiveProxy outbound could not reset a stream after its written bytes were acknowledged without giving up bytes in flight | A NaiveProxy tunnel over HTTP/3 ends with RESET_STREAM as naiveproxy's does without losing its last upload | none | API: `crates/proxy/src/naive/h3_tests.rs::a_wait_for_acknowledgements_ends_when_the_peer_stops_the_stream`, `crates/proxy/src/naive/h3_tests.rs::a_wait_for_acknowledgements_ends_when_the_connection_closes` |
| quinn | Public `RecvStream::poll_read_chunk` | h3-quinn needs to poll a chunk read without moving the stream into a future | As the h3-quinn `RecvStream` row | none | API: `crates/proxy/src/naive/h3_tests.rs::a_quic_tunnel_ended_while_its_reader_waits_stops_the_stream_cancelled` |
| quinn | Read-only `Incoming::initial_src_cid` | The ShadowQUIC server must bind each accepted connection to the client Initial's source connection id Quinn already parsed | A ShadowQUIC client claims only the capture its own Initial started | none | none: a type-level accessor; its only caller, `crates/proxy/src/server/shadowquic/mod.rs`, does not compile without it |
| quinn-proto | `send_quantum`, `on_packet_lost`, `min_pacing_delay` and explicit-rate pacing | Quinn's pacer derives its rate from the window and RTT, so a fixed-rate controller could not pace at its configured rate: Hysteria 2 Brutal on `main` sent 0.106 Gbit/s against a 100 Mbit/s budget. No finding number | Hysteria 2 Brutal upload holds its configured rate: WAN 97.10 against Go's 97.39 Mbit/s (−0.17%), core CPU −41.88% (`clgpq_linux_hy2_wan_1`); `main`'s overshoot is in `cxe_brutal_upload_formal_2` | No new constant: the refill reuses Quinn's own 2 ms burst interval with the controller's `min_pacing_delay` as headroom; Brutal's 4 ms burst and 1 ms delay are `crates/quic`'s | Reverted, in part: explicit-rate pacing (m-pacing, the rate dropped) turned `vendor/quinn-proto/src/connection/pacing.rs::explicit_rate_is_independent_of_window_and_rtt`, run by `crates/proxy/tests/quinn_pacing.rs`, red. send_quantum, on_packet_lost and min_pacing_delay are hooks the controllers implement, not reverted on their own |
| quinn-proto | Requeue unacknowledged STREAM data on a PTO; withdraw acknowledged copies | A PTO with no new STREAM data sent only control frames, so lost STREAM bytes waited for loss detection where quic-go probes with the oldest packet's frames. No finding number | Tail recovery of a lossy QUIC tunnel matches quic-go's. No measured gain | none | Reverted, in part: requeueing STREAM data on a PTO (m-pto-streams) turned `crates/proxy/tests/quinn_pto.rs::pto_probe_retransmits_before_new_ack` red; withdrawing acknowledged copies was not reverted on its own |
| quinn-proto | `SendStream::wait_acked` and `StreamEvent::Acked` | A client could not reset a stream after its written bytes were acknowledged without giving up bytes in flight | As the quinn `SendStream::poll_acked` row | none | API: `crates/proxy/tests/quinn_pto.rs::a_waited_stream_is_acknowledged_only_once_its_bytes_are`, `crates/proxy/tests/quinn_pto.rs::a_waited_stream_whose_packet_is_lost_is_acknowledged_after_the_retransmission` |
| quinn-proto | A DATAGRAM-only packet does not bundle a pending ACK | Quinn bundled a pending ACK into every packet, so a request-response over datagrams gave the peer one ACK per small packet; on the Windows VM mihomo's BBR server then sampled about 75 KB/s and paced `udp-rr` replies 1.5 ms apart after a bulk transfer, against Go's 0.21 ms (`clw_rrack_2`). No finding number | `udp-rr` replies after a bulk transfer to a mihomo QUIC server (TUIC, Hysteria 2) are not held back by its pacer. Only the Windows VM run measured it | One ACK every second ack-eliciting packet: sing-box quic-go `received_packet_tracker.go:79,187,209-213`, `packet_packer.go:724-729`, `framer.go:62-71` (B); Quinn's own threshold is the same | Reverted: `crates/proxy/tests/quinn_pto.rs::datagram_replies_acknowledge_every_second_datagram`, `crates/proxy/tests/quinn_pto.rs::a_lone_datagram_is_acknowledged_when_the_ack_delay_ends` |
| quinn-proto | `ControllerFactory::build_migrated` and `PathData::migrated` | A Hysteria 2 server rebuilt a migrating client's controller from the configured initial one, dropping the negotiated Brutal or BBR. No finding number | A Hysteria 2 server keeps the negotiated Brutal or BBR when a client's address changes. Tests only, no measurement | none here; Brutal's 100 ms reset RTT is set in `crates/quic` | Reverted: building a migrated path with upstream's constructor instead of the migrated one (m-migrated) turned `crates/proxy/src/server/hysteria2/tests.rs::ipv6_client_port_migration_keeps_negotiated_brutal_and_bbr` and `crates/proxy/src/server/hysteria2/tests.rs::ipv4_client_ip_change_keeps_negotiated_brutal_and_bbr` red; the factory's build_migrated is the hook that path calls |
| quinn-proto | Reject a STREAM FIN below already-received offsets and unify final-size checks | F83: an initial FIN shorter than the bytes already received left the read `Blocked` instead of failing with FINAL_SIZE_ERROR (RFC 9000 §4.5) | A malformed or hostile peer cannot hang a QUIC stream read. Conformance, not measured | none | Reverted: `crates/quic/tests/quinn_rfc.rs::shorter_initial_fin_and_reset_return_final_size_error`, with the row's hunks reverted together, the FIN check and the unified final-size checks both |
| quinn-proto | Accept wide-encoded numeric transport parameters; reject duplicate `grease_quic_bit`, `min_ack_delay`, and ignored/unknown IDs | F84: a legal non-minimal varint in a numeric transport parameter failed the handshake, and duplicate extension or unknown IDs were accepted (RFC 9000 §7.4, §16) | Handshakes with peers that wide-encode parameters. Conformance, not measured | none | Reverted: `crates/quic/tests/quinn_rfc.rs::wide_encoded_numeric_transport_parameters_accepted`, `crates/quic/tests/quinn_rfc.rs::duplicate_extension_and_unknown_transport_parameters_rejected`, with the row's hunks reverted together |
| quinn-proto | Enforce the full RFC 9000 §12.4/§12.5 0-RTT frame permission table | F86: 0-RTT rejected an application CONNECTION_CLOSE and accepted PATH_RESPONSE and other forbidden frames | 0-RTT follows RFC 9000. Conformance, not measured | none | Reverted: `crates/quic/tests/quinn_rfc.rs::zero_rtt_rejects_forbidden_frames`, `crates/quic/tests/quinn_rfc.rs::zero_rtt_allows_application_close_and_permitted_frames` |
| quinn-proto | Accept matching `PATH_RESPONSE` on any network path (RFC 9000 §8.2.3) | F87: path validation ignored a matching response that came back over the old path | A migration validates when the response returns by another path. Conformance, not measured | none | Reverted: `crates/quic/tests/quinn_rfc.rs::path_validation_accepts_response_from_old_path` |
| quinn-proto | Reject `RETIRE_CONNECTION_ID` for unissued sequence `>= issued` or carrying packet `dst_cid` (RFC 9000 §19.16) | F88: a retirement of the next unissued sequence (off by one) or of the carrying packet's own destination id was accepted | Conformance, not measured | none | Reverted: `crates/quic/tests/quinn_rfc.rs::retire_connection_id_rejects_unissued_boundary`, `crates/quic/tests/quinn_rfc.rs::retire_connection_id_rejects_carrying_packet_dst_cid`, with the row's hunks reverted together; each test checks one of the two rejections |
| quinn-proto | Reset `pto_count` and `loss_probes` when discarding a packet number space (RFC 9002 §6.2.2, Appendix A.11) | F89: Initial's PTO backoff carried into the Handshake space after its keys were discarded, delaying probes | A lossy first flight recovers at the Handshake PTO, not a backed-off one. Not measured | none | Reverted: `crates/quic/tests/quinn_rfc.rs::discard_space_resets_pto_backoff`, with the row's hunk reverted, both counters |
| quinn-proto | Check 62-bit packet payload length, Initial token length, and ACK range count in `u64` before narrowing to `usize` | F91: a 32-bit target narrowed 62-bit wire lengths to `usize` before the bounds check | 32-bit builds only; no shipped 32-bit target is measured | none | Reverted, fix by fix, only on a 32-bit target (armv7 under qemu-arm, run clquinn-f91-arm32-v2; green on the 64-bit gate): the payload length check alone reverted turned `crates/quic/tests/quinn_rfc.rs::wide_62bit_payload_length_rejected_without_truncation` red, the Initial token length check alone `crates/quic/tests/quinn_rfc.rs::wide_62bit_initial_token_length_rejected_without_truncation`, and the ACK range count check alone `crates/quic/tests/quinn_rfc.rs::wide_62bit_ack_range_count_rejected_without_truncation`, each leaving the other two green |
| quinn-proto | Per-packet BBR delivery-rate sampling, explicit pacing with a 4 ms burst, first-sample `min_rtt` initialization and 10 s expiry, and protocol-specific quiescence and application-limited rules | F1271: upstream sampled one packet over the gap between two ACK-processing times and never expired its maximum, so the estimate ran 10 to 40 times the link, the window sat at its cap and a WAN sender stayed in Startup; F90 and F166: BBR entered ProbeRTT at start | Hysteria 2, TUIC and ShadowQUIC with BBR: steady estimate 0.98 of the link in BBRF's D1 `wan` check (36.59 to 36.63 MB/s). A 2 ms burst instead of 4 ms cut Hysteria 2 `tcp-up` by 85.3% on the 300 Mbit/s, 40 ms VM link (`.agents/reference-choices.md`) | 65,536 B/s floor, 100 ms unmeasured RTT, 4 ms burst of at least 10 packets, 1 ms minimum delay: mihomo `3c0d10a5` `bbr_sender.go:26,650`, `pacer.go:12,53-58` (B); 10 s min-RTT expiry and 200 ms ProbeRTT: `bbr_sender.go:51,53` (B); 1 ms application-limited threshold: sing-box quic-go `sent_packet_handler.go:142,362-376` (B) | Reverted, in part. This batch's two mutations: the 4 ms burst back to 2 ms (m-bbr-burst) turned `vendor/quinn-proto/src/congestion/bbr/mod.rs::metrics_publishes_explicit_rate_floor_four_ms_burst_and_min_delay`, run by `crates/quic/tests/quinn_bbr.rs`, red; the first pacing rate from the model RTT instead of the path's minimum (m-bbr-minrtt) turned `crates/quic/tests/bbr_startup.rs::first_pacing_rate_uses_path_min_rtt_and_sees_same_batch_rtt_update` red. The BBR rework's own mutation runs turned these red: the bandwidth maximum's expiry after ten rounds, F1271's second half (m05), `vendor/quinn-proto/src/congestion/bbr/mod.rs::bandwidth_filter_expires_after_ten_rounds_for_unlimited_samples_only`; the send phase and application-limited marking (m06, m07), `crates/quic/tests/bbr_startup.rs::short_gso_segment_reports_its_send`, `crates/quic/tests/bbr_startup.rs::mihomo_marks_app_limited_from_prior_in_flight`; quiescence through an empty batch (m10), `vendor/quinn-proto/src/congestion/bbr/mod.rs::empty_ack_event_changes_neither_phase_nor_quiescence`. Not reverted on their own: F1271's per-packet sampler, which `vendor/quinn-proto/src/congestion/bbr/sampler.rs::back_to_back_ack_events_do_not_raise_the_estimate` covers but no mutation took away, and F90 and F166's first-sample min_rtt with its 10 s expiry, for which no revert is on record |
| quinn-proto | Bound stock BBR's Startup window: grow only below the target, scale the sample-less target by the gain, and add no ACK-aggregation excess in Startup; cap the window at 20000 packets | F1260: upstream compared the 2.885 gain with a byte target, which always held, so every Startup ACK grew the window without bound (149 MB and 2,045 MB windows in QBD's 11-29 runs); F1261 (the `standard` part): the ACK-aggregation excess grew by every acknowledged byte while no sample existed | BBR's window stays bounded in Startup. No measurement after the fix | 20000 packets: mihomo `transport/tuic/congestion/cubic_sender.go:18`, quic-go's `MaxCongestionWindowPackets` (B); the sample-less target as gain times initial window: mihomo `bbr_sender.go:656-667,922-951` (B); `bytes_per_second` divides in `u128` because the product overflows above about 18 GB (C) | Reverted, in part: growing only below the target (m-bbr-grow) turned `vendor/quinn-proto/src/congestion/bbr/mod.rs::startup_window_stops_at_its_bandwidth_target` and `vendor/quinn-proto/src/congestion/bbr/mod.rs::startup_without_a_bandwidth_sample_stops_at_gain_times_initial_window` red; the 20000-packet cap (m-bbr-cap) turned `vendor/quinn-proto/src/congestion/bbr/mod.rs::the_window_never_exceeds_twenty_thousand_packets` red; all run by `crates/quic/tests/quinn_bbr.rs`. Scaling the sample-less target by the gain and adding no ACK-aggregation excess in Startup (F1261) were not reverted on their own |
| quinn-proto | BBR's windowed max filter replaces its second and third choices by value and by their own age | Upstream compared the choices' rounds and aged both from the best one, so a steadily falling series kept an old maximum. No finding number | BBR's bandwidth estimate and ACK-aggregation height follow a falling link. Not measured on its own | none; the rule is mihomo `windowed_filter.go:102-149` (B) | Reverted: `vendor/quinn-proto/src/congestion/bbr/min_max.rs::candidates_are_replaced_by_value_and_their_own_age`, run by `crates/quic/tests/quinn_bbr.rs` |
| quinn-proto | `BbrTuning`: per-profile gains and Startup rules for `BbrConfig`, with `standard` default aligned to mihomo and sing-quic (2.0 Startup window gain, `drain_to_target` off) | Concord's BBR profiles needed their own copy of the state machine, and upstream's default (2.885 window gain, draining to target) was not the references' `standard`; F1261 (the `standard` part) | Every BBR profile runs the stock state machine with the references' gains. Parity, not measured | 2.0 window gain, drain to target and Startup ACK aggregation off: mihomo `bbr_sender.go:139-147`, sing-quic `bbr_sender.go:123-131` (B); ProbeBW gain cycle and 1.25 growth target: mihomo `bbr_sender.go:42,57` (B); 3 flat rounds: upstream's | Reverted, in part: drain_to_target back on (m-bbr-drain) turned `vendor/quinn-proto/src/congestion/bbr/mod.rs::standard_tuning_does_not_hold_probe_bw_drain_past_one_rtt`, run by `crates/quic/tests/quinn_bbr.rs`, red; the 2.0 Startup window gain was reverted only in the BBR rework's own run (m03, back to 2.885), on `crates/quic/src/bbr.rs::every_profile_name_builds_bbr_with_its_tuning` among others; the tuning type itself is an API, whose revert is a compile error |
| quinn-proto | Decouple `TransportConfig::max_datagram_frame_size` from `datagram_receive_buffer_size` (clamped to window), enforce exact wire frame length with `PROTOCOL_VIOLATION`, and reject sending when peer `max_datagram_frame_size < 2` (RFC 9221 §3) | F85: a DATAGRAM frame above the advertised limit reached the application queue instead of closing the connection; F203: a peer limit of 0 or 1 let the sender write an illegal empty frame | TUIC, Hysteria and ShadowQUIC datagrams follow RFC 9221. Conformance, not measured | Frame limit `window − size_of::<Datagram>() + 1`, the largest the window holds (C); 2 bytes, the type and a zero length of a 0x31 frame (RFC 9221 §4, A) | Reverted, in part: the exact wire length (m-dgram-wire) turned `crates/quic/tests/quinn_rfc.rs::datagram_frame_over_advertised_limit_closes_with_protocol_violation` and `crates/quic/tests/quinn_rfc.rs::datagram_frame_limit_zero_rejects_any_datagram_with_protocol_violation` red; refusing to send under a peer limit below 2 (m-dgram-min) turned `crates/quic/tests/quinn_rfc.rs::datagram_send_rejects_peer_limit_below_min_encoded_frame` red; decoupling the frame limit from the receive buffer was not reverted on its own |
| quinn-proto | Credit a datagram's anti-amplification bytes only to the path it came from, the whole datagram, measured before decryption; send an off-path PATH_RESPONSE under its destination's limit and outside the current path's recovery state | F163: bytes from any address raised the current path's three-times allowance; F630: an off-path PATH_RESPONSE spent the current path's budget and entered its recovery state | QUIC listeners (Hysteria 2, TUIC, ShadowQUIC) keep RFC 9000's amplification bound per address. Not measured | Three times: RFC 9000 §8.1 (A); sixteen addresses: upstream's `MAX_PATH_RESPONSES`, unchanged | Reverted, in part: crediting only the path a datagram came from (m-amp, F163) turned `crates/quic/tests/quinn_rfc.rs::anti_amplification_credit_ignores_other_addresses` red; counting the whole datagram before decryption was not reverted on its own; F630: `crates/quic/tests/quinn_rfc.rs::off_path_response_does_not_use_the_current_paths_send_budget`, `crates/quic/tests/quinn_rfc.rs::ack_ending_in_an_off_path_response_leaves_rtt_and_loss_alone`, not reverted separately in this batch |
| quinn-proto | Reason about RTT, loss and congestion only from acknowledged packets that have a record, apart from the largest number the peer acknowledged, which orders ECN feedback with or without counts | An ACK ending in an off-path probe, which has no record, gave RTT, loss and congestion another packet's send time, and the RTT sample went to the current path rather than the one the packet left on. No finding number | RTT and loss stay right across a migration. Not measured | none | Reverted, in part: the RTT sample going to the path its packet left on (m-rtt-path) turned `crates/quic/tests/quinn_rfc.rs::rtt_sample_goes_to_the_path_its_packet_was_sent_on` red; leaving loss, congestion and ECN to packets that have a record was not reverted on its own |
| quinn-proto | Probe Application Data only once the handshake is confirmed, and confirm it on an ACK of a 1-RTT packet | F164: a client armed an Application Data PTO as soon as its TLS finished, before the server was known to read 1-RTT | No Application Data probes the server cannot yet read. Not measured | none | Reverted, fix by fix: probing Application Data only once the handshake is confirmed (m-hs-probe) turned `crates/quic/tests/quinn_rfc.rs::client_application_pto_waits_for_handshake_done` red; confirming on an ACK of a 1-RTT packet (its hunk reverted) turned `crates/quic/tests/quinn_rfc.rs::client_one_rtt_ack_confirms_the_handshake` red |
| quinn-proto | Take the assembler's unique-byte bound in `u64` before narrowing | F165: on a 32-bit target with a window above 4 GiB the span was narrowed before the minimum, defragmenting early | Nothing on 64-bit targets | none | none: only a 32-bit target with a stream or connection window above 4 GiB can tell the two orders apart, and Concord's windows are far smaller (F165) |
| quinn-proto | Read-only `Incoming::initial_src_cid` | The quinn accessor of the same name needs it | As the quinn `Incoming::initial_src_cid` row | none | none: a type-level accessor; the quinn accessor and its caller, `crates/proxy/src/server/shadowquic/mod.rs`, do not compile without it |
| quinn-proto | Handshake error hook on the client config | A failed handshake reaches the caller as a `TransportError` holding only the text of the rustls error, so the `retry_configs` of an ECH rejection are lost. No finding number | A QUIC node whose server rotated its ECH keys connects with the server's list instead of failing until its HTTPS record or configuration changes | none | API: `crates/proxy/src/quic/ech_retry_tests.rs::a_rejected_offer_is_retried_once_with_the_servers_list`, `crates/proxy/src/quic/ech_retry_tests.rs::later_dials_offer_the_servers_list` |
| rustls | Check that a buffered client can be exported to the record engine | A buffered client handed to the record engine could drop retained data, a partial handshake message, pending output or a queued KeyUpdate answer; the last sent the first native record under the new key at sequence zero | TLS nodes on the record engine do not fail after a server KeyUpdate | none | Reverted, in part: refusing a handoff with a queued KeyUpdate answer (m-keyupdate) turned `crates/tls/src/tests/split.rs::a_queued_key_update_answer_rules_out_a_handoff` red; the checks for retained data, a partial handshake message and pending output were not reverted on their own |
| rustls | Verifier entry for the handshake of a rejected ECH offer | A verifier that accepts a server by a pin, another name or no check at all for ordinary handshakes also accepted the server of a rejected ECH offer, whose `retry_configs` then became the node's ECH list. No finding number | A node takes retry configs only from a server verified for the ECH config's public name | none | Reverted: `crates/proxy/src/quic/ech_retry_tests.rs::skip_cert_verify_does_not_admit_a_retry_list`, `crates/proxy/src/quic/ech_retry_tests.rs::name_cert_verify_does_not_admit_a_retry_list`, `crates/proxy/src/quic/ech_retry_tests.rs::a_certificate_pin_does_not_admit_a_retry_list`, `crates/tls/src/tests/ech_retry.rs::rustls_takes_no_retry_list_from_a_server_skip_cert_verify_let_through` |
| rustls | Test-only server option that answers an ECH offer with `retry_configs` | rustls servers never send `retry_configs`, so nothing in process could reject a QUIC client's ECH offer with a new list | Nothing in a shipped build: the feature is enabled only by a dev-dependency | none | API: `crates/proxy/src/quic/ech_retry_tests.rs::a_rejected_offer_is_retried_once_with_the_servers_list` |
| shadowsocks | Zero AEAD-2022 UDP padding in both directions | An encoder advanced over unwritten bytes before sealing the packet | The UDP interop fixtures can use nonzero backing storage without transmitting its contents | none | Reverted: `crates/proxy/src/ss/udp/mod.rs::vendor_2022_client_zeroes_udp_padding` and `crates/proxy/src/ss/udp/mod.rs::vendor_2022_server_zeroes_udp_padding` |
| shadowsocks | Zero the AEAD-2022 request padding | The request padding was sent as uninitialised memory | No heap bytes on the wire in SS2022 TCP requests | none | none: `a_2022_request_under_900_bytes_carries_1_to_900_bytes_of_zero_padding` in `crates/proxy/src/ss/crypto.rs` reads the padding and requires zeros, but with the change reverted the freshly allocated bytes still came out zero, so it passes; uninitialised memory has no content a test can count on |
| shadowsocks | Send the first write over as many chunks as it needs | A first write longer than one chunk reported itself written after one chunk, losing the rest | No data loss when a chained protocol's first write exceeds a chunk; the relay's 4 KiB first write never did | Chunk limits 0x3FFF and 0xFFFF are SIP004 and SIP022 maxima (A) | Reverted: `crates/proxy/src/ss/crypto.rs::a_first_write_longer_than_a_chunk_reaches_the_server_whole` |
| shadowsocks | AEAD-2022 padding of 1 to 900 bytes under 900-byte payloads | Only an empty payload was padded, by 0 to 900, so one stream in 901 had the zero padding SIP022 forbids and non-empty short payloads had none | SS2022 TCP request headers shaped as sing-shadowsocks sends them | 1 to 900 below a 900-byte payload: metacubex/sing-shadowsocks `v0.2.13` `shadowaead_2022/protocol.go:314-316` (B) | Reverted: `crates/proxy/src/ss/crypto.rs::a_2022_request_under_900_bytes_carries_1_to_900_bytes_of_zero_padding` |
| shadowsocks | `set_clock`; split halves; owned in-place writes | Reads and writes of one connection serialised on a lock; each chunk was copied before sealing; SS2022 checked timestamps on the system clock while the engine corrects time by NTP | Shadowsocks and SS2022 upload core CPU per GB −7% and −6% against `main`, as part of a larger change that is not split by row; an SS2022 server on a skewed system clock still serves | Chunk limits as the first-write row (A); in-place sealing follows sing-shadowsocks2 `internal/shadowio/writer.go::WriteBuffer` (B) | Reverted, in part: reading timestamps on the engine's clock instead of the system's (m-clock) turned `crates/proxy/tests/ss_server_clock.rs::an_aead_2022_server_reads_timestamps_on_the_engines_clock` red. Split halves and owned in-place writes were not reverted: `crates/proxy/src/ss/crypto_owned_tests.rs::classic_aead_owned_sealing_matches_the_existing_writer` and `crates/proxy/src/ss/crypto_owned_tests.rs::a_split_keeps_accepted_ciphertext_before_later_writes` call into_split, can_encrypt_in_place and encrypt_in_place, which this change adds, so a plain revert does not compile, and no behaviour mutation (one lock for both directions, a copy before sealing) was written in this batch |
| shadowsocks | `ProxyClientStream::from_stream_with_key` | A node had to keep a whole `ServerConfig` (296 B, with the password and a shared identity-key list) to open a stream, in every one of the nodes of a large profile | About 315 B less per Shadowsocks node | none | Reverted, in part: not setting the AEAD-2022 response-header state from the method passed in turns `crates/proxy/src/ss/crypto.rs::a_2022_answer_to_another_request_is_refused` red, and passing no identity keys turns `crates/proxy/src/ss/crypto.rs::a_stream_built_from_a_nodes_keys_talks_both_ways` red; the entry point itself is an API, whose revert is a compile error |
| tailscale | `Manager.SetConfigHook`, and `QueryTailnet` on `Manager` and `Resolver` | The mesh had to rebuild the installed DNS config and its tailnet queries could reach default or cloud-host resolvers; a nil hook after an installed config panicked (F1403) | Tailnet names never reach public or cloud resolvers; the mesh answers from the installed config | none | API: `crates/tsnet/go/dns_node_test.go::TestSetConfigHookPublishesOnlyInstalledConfigs`, `crates/tsnet/go/dns_node_test.go::TestATailnetQueryNeverReachesTheResolversOfACloudHost` |
| tailscale | `Server.Logout` on the node's own `LocalBackend` | Logging out through the LocalAPI turned a dial timeout into untyped HTTP 500 text (the F808 family) | Logging out of a Tailscale node whose control server is unreachable reports a timeout | none | API: `crates/tsnet/go/netmap_test.go::TestLogoutWhoseDialTimedOutSaysSo` |
| tailscale | Control errors wrap their causes with `%w` | When both control ports failed, or the control key fetch or register-response decode failed, the cause was flattened into text, so `errors.Is` could not find a timeout (the F808 family) | Tailnet control timeouts are reported as timeouts | none | none: the tests build these wrapped errors themselves, and reaching the vendored lines needs a control server that fails on both ports |
| tailscale | `ts_omit_netstack` leaves gVisor out of `tsnet` | Concord carries tailnet traffic on its own stack, yet the library linked gVisor as a second one | The library is 3 to 4 MB smaller on each target: macOS arm64 17,383,184 to 14,389,696 B | none | none: reverted, the tag is ignored and gVisor links again, which only the library's size shows |
| tailscale | `Server.TailnetDial`, `Server.ServePeerAPI` and a fixed PeerAPI port for a host with its own stack | Without netstack nothing made the node's own dials into the tailnet or accepted its PeerAPI, which it still advertised | Split DNS resolvers inside the tailnet and peers' PeerAPI requests keep working | PeerAPI port 1: (B) `ipn/ipnlocal/peerapi.go:1031` | Reverted, the fixed port alone: `crates/tsnet/go/peerapi_test.go::TestAPeersPeerAPIRequestIsServedOnTheConnectionConcordHandsIn` saw a kernel port. The two members are interfaces: that test also fails when the glue stops calling ServePeerAPI, and `crates/tsnet/go/tailnet_dial_test.go::TestASplitResolverInTheTailnetIsAskedThroughConcord` over UDP and TCP when TailnetDial is unset |
| tailscale | At most 256 of peers' DNS queries in flight | A same-user peer's `/dns-query` streams, 250 on each PeerAPI connection, each made the node forward and hold carried connections with their buffers until the query ended: 8800 in flight held 2.28 GB once no thread bounded them | A peer's queries past 256 in flight fail at once, so the forwarding they hold stays bounded; a request whose body has not arrived yet is not counted, as upstream | 256: upstream `net/dns/manager.go:48` `maxActiveQueries`, the bound on the queries `Manager.query` answers at once (B) | Reverted: `crates/tsnet/go/dns_node_test.go::TestAPeerGetsAtMost256QueriesInFlightAndTheRestAreRefusedAtOnce` |
| tailscale | `Server.HostLogin` | tsnet asked for a login once, at start, while Concord has to ask whenever a node needs one and report a request that fails; both asking at start would send a configured auth key twice | A node that needs a login always ends up with a link or a reason, and asks for it once | none | API: without the member `crates/tsnet/go/main.go` does not compile; no test counts the requests tsnet would add |
| tailscale | `Server.WithholdAuthKey` | The configured auth key went out again at every start, so a node the user had logged out, or had signed in by hand after the key was refused, was registered with that key when it was rebuilt | A logout and a sign-in by hand last across restarts and reloads until another key is configured | none | API: without the member `crates/tsnet/go/main.go` does not compile. Not asked: `crates/tsnet/go/authkey_test.go::TestAKeyIsNotSentAgainAfterALogout`, `crates/tsnet/go/authkey_test.go::TestARefusedKeyIsNotSentAgainAfterASignInByHand` |
| tailscale | Restore the cached state key on a failed file write | A failed write left the new value in memory, so a retry skipped the write and a restart lost the change | An auth key can be retired after storage recovers | none | Reverted: `crates/tsnet/go/store_test.go::TestFileStoreRetriesAFailedWrite` |
| tailscale | `Server.PortMapDialer` | The port mapper dials with `Server.Dialer`, so a host whose `Dialer` goes through a proxy would send UPnP requests for its own gateway to that address on the proxy's network | Port mapping under a `dialer-proxy` asks the device's gateway | none | Reverted: `vendor/tailscale/net/portmapper/concord_test.go::TestAPortMapDialerDialsTheGatewayInPlaceOfTheDialer`; the glue's dialer: `crates/tsnet/go/dialer_proxy_test.go::TestPortMappingUnderADialerProxyDialsTheGatewayFromTheDevice` |
| tailscale | Bound the UPnP mapping release | `upnpMapping.Release` waits for the gateway's answer with no deadline, under the lock and on the path that closes magicsock | A gateway that never answers `DeletePortMapping` holds a node's stop for five seconds instead of for good | none | Reverted: `vendor/tailscale/net/portmapper/concord_test.go::TestClosingEndsWhileTheGatewayHoldsItsAnswerToADeletion` |
| tailscale | UPnP requests stay on the gateway with `PortMapDialer` | A UPnP client follows the control URL and the redirects its gateway gives it, to any host, and the port mapper's dialer leaves from the device while the node's other connections go through a proxy | Under a `dialer-proxy` the only TCP that leaves from the device is to the gateway | none | Reverted: `vendor/tailscale/net/portmapper/concord_test.go::TestUPnPWithAPortMapDialerReachesOnlyTheGateway` |
| tailscale | UPnP SOAP requests use the port mapper's client | goupnp's service clients carry a zero `http.Client`, so every SOAP request dialed with `http.DefaultTransport`: past socket protection on Android, and under a `dialer-proxy` to any host the gateway's description named | UPnP keeps to the host's sockets and, under a `dialer-proxy`, to the gateway | none | Reverted: `vendor/tailscale/net/portmapper/concord_test.go::TestUPnPWithAPortMapDialerReachesOnlyTheGateway` |
| tailscale | DERP is dialed with `Server.Dialer` | `derphttp` resolves a relay's name locally and dials it directly even when the host supplies the dialer | A node with a `dialer-proxy` holds its DERP session through the proxy, at the DERP map's address for the relay, or by the relay's name when the map gives none | none | Reverted, for the session alone: `crates/tsnet/go/hooks_test.go::TestADialerProxyCarriesTheDERPSession` |
| tailscale | Control transports take their proxy from the `useproxy` hook alone | Both control transports clone `http.DefaultTransport` and assign `Proxy` only when `useproxy` is linked, so without it the clone keeps `ProxyFromEnvironment` | With `HTTP_PROXY` or `HTTPS_PROXY` set, a node still dials its control server through the host's dialer or its `dialer-proxy` | none | Reverted, each transport alone: `crates/tsnet/go/envproxy_test.go::TestControlRequestsDoNotGoToTheEnvironmentsProxy` |
| tailscale | Resolver UDP sockets open with `Server.ListenPacketFunc` | The DNS forwarder opened its UDP sockets itself, so queries to a tailnet's public resolvers skipped the host's socket protection and interface binding | A node's DNS queries leave on the device's network like its other traffic, and do not loop into a VPN | none | Reverted: `crates/tsnet/go/hooks_test.go::TestTheTailnetsResolversAreQueriedThroughTheHostsUDPListener` |
| tailscale | A user dial without a route table uses the system dialer | `tsdial` dials a non-tailnet address with a plain `net.Dialer` while it has no route table, and the DNS forwarder's TCP queries are user dials | A node's TCP queries to its tailnet's resolvers keep to the host's sockets and its `dialer-proxy` | none | Reverted: `crates/tsnet/go/userdial_test.go::TestAUserDialWithoutARouteTableUsesTheHostsDialer` |
| tailscale | `Server.ExtraRootCAs` | `tsnet` has no way to set the extra roots its control client and DERP take, and Concord passes the certificates the profile trusts | A control server with a certificate from a profile's own CA keeps working | none | API: `crates/tsnet/go/hooks_test.go::TestANodeTrustsTheRootsItIsGivenForItsControlServer` |
| tokio | Notify peer workers only after `transition_from_parked` removes self from `idle.sleepers` | A worker woken by the driver with two or more tasks was still in `idle.sleepers`, so it could pick itself to notify: a no-op park on its next turn and `is_searching` set wrongly | Fewer spurious wake-ups on multi-thread runtimes; not measured apart from the yield row | none | Reverted: `vendor/tokio/src/runtime/scheduler/multi_thread/worker.rs::driver_batch_wake_does_not_self_notify_or_mark_searching`, `crates/platform/tests/tokio_scheduler.rs::driver_batch_wake_does_not_self_notify_extra_park` |
| tokio | Check pending queues in `transition_worker_from_searching` before waking a parked worker | A searching worker that found nothing still woke a parked peer, so one remote spawn woke two workers | Fewer wake-ups per remote spawn; not measured apart from the yield row | none: reuses the `SeqCst` read-modify-write order of `transition_to_parked` (C) | Reverted: `vendor/tokio/src/runtime/scheduler/multi_thread/worker.rs::single_remote_task_does_not_wake_second_worker`, `crates/platform/tests/tokio_scheduler.rs::single_remote_task_wakes_only_one_worker`; the vendor/tokio test was not run reverted |
| tokio | Notify peer workers on `yield_now` only when `should_notify_others()` is true | A lone task's `yield_now` woke a parked driver worker it did not need: 24 `eventfd` writes per MB on Linux TUN UDP | Linux TUN CPU per GB: DIRECT `udp-stream` −12% (ties sing-box), single-queue `tcp-rr` −25% CPU per transaction (Linux VM); Qualcomm Snapdragon 888 phone `tcp-rr` −18% CPU per transaction | none: upstream's own `should_notify_others()` predicate | Reverted: `vendor/tokio/src/runtime/scheduler/multi_thread/worker.rs::single_self_notified_task_does_not_wake_parked_worker`, `crates/platform/tests/tokio_scheduler.rs::single_self_notified_task_does_not_wake_parked_worker`; the vendor/tokio test was not run reverted |
| tokio | Fire traditional wheel timers at their nanosecond deadline instead of rounding up to the next millisecond | `deadline_to_tick` added 999,999 ns and the driver parked for whole milliseconds, so every sleep overshot by up to 1 ms | Timers, timeouts and pacing waits end at their deadline instead of up to 1 ms late. Measured only as benchmark `tcp-rr` p50 against Go (Linux and macOS VMs, XHTTP packet-up), jointly with the mio rows | Wheel slots stay 1 ms wide, upstream's granularity (C) | Reverted: `crates/platform/tests/timer_deadline.rs::a_tokio_sleep_reaches_its_nanosecond_deadline_without_millisecond_rounding`, `vendor/tokio/src/runtime/time/tests/mod.rs::a_deadline_inside_a_millisecond_fires_at_its_nanosecond`; the vendor/tokio test calls the changed wheel API and so does not compile reverted |
| tokio | Use `mio`'s overlapped `ConnectEx` for Windows TCP connects | As the mio `ConnectEx` row: tokio's connect is the call site | As the mio `ConnectEx` row | none | Covered: `crates/platform/tests/windows_connect_ex.rs::connect_success_updates_context_and_leaves_the_port`, `crates/platform/tests/windows_connect_ex.rs::dropping_a_pending_connect_closes_its_socket_at_once`, Windows only. This row, tokio's call site, was not reverted: no Windows VM job for it ran in this batch. VMIO's m28 (clvmio-win-tests-20) changed the layer below, the drop of mio's ConnectEx, to leak the socket, and turned the second test red; that shows tokio's connect reaches mio's ConnectEx and that the test sees a leaked socket, not what tokio does with this row reverted. No mutation targeted the first test |
| tokio | Wait for a Windows waitable handle on the I/O driver | As the mio waitable handle row: tokio owns the poller and exposes no other way to register a source on Windows | As the tun-rs wintun row | none | API: `crates/platform/tests/handle_wait.rs::a_wait_whose_runtime_is_gone_fails_and_drops_on_another`; the other tests of the mio row run through it. Reverted on the Windows 11 ARM64 VM (run wtx-wintest-1): keeping the readiness after reporting it (m3-readiness-kept) turned `crates/platform/tests/handle_wait.rs::a_wait_whose_signal_was_taken_stays_pending` red |
| tun-rs | `AsyncDevice::into_sync` keeps the owned device | Handing a TUN device to Concord's queue reactor by adopting its raw fd reset VNET and offload state and dropped queued packets | Linux and Android TUN queue owner, which the TUN throughput gain needs; not measured alone | none | none: a type-level accessor; `crates/tun/src/device/queued.rs` does not compile on Linux or Android without it, and no test opens a real TUN device |
| tun-rs | `AsyncDevice::poll_read_with` on macOS runs a caller's read under the device's readiness | The macOS utun batch read ran without asking whether the device was readable, so each driver pass called `recvmsg_x` on an empty queue and then `readv` only to clear the readiness: 8.25 empty reads per TUN `tcp-rr` transaction | Less CPU on macOS TUN: a diagnostic build of this change on `abad2278f` took 22% off the CPU per `tcp-rr` transaction (macOS VM, five paired rounds) | none | API: `crates/tun/src/device/apple.rs::an_unreadable_utun_is_not_read`, `crates/tun/src/device/apple.rs::a_packet_after_a_drained_utun_wakes_the_reader` |
| tun-rs | wintun reads wait on tokio's I/O driver instead of a blocking thread | An empty wintun ring handed the wait to a `blocking` thread, which allocated and zeroed a 65,546-byte buffer, waited, read one packet and woke a tokio worker to copy it again: 23–27% of Concord's CPU in TUN `tcp-rr` and SS-2022 `tcp-down` on the Windows VM | Less CPU on Windows TUN. Against the base on the Windows 11 ARM64 VM, median change over five rounds [95% interval] (runs wtx_m1, wtx_m2): CPU per `tcp-rr` transaction -30.8% [-45.8, -13.1] DIRECT, -24.9% [-30.2, -11.6] SOCKS5, -27.4% [-38.7, -6.6] SS-2022; CPU per GB of SS-2022 `tcp-down` -29.5% [-41.2, +2.3], which the interval does not settle; `udp-stream` showed no change | none: no spin before the wait, as sing-tun's Go stack (`95b95fdbf4fc` `stack_go_io_windows.go:120-206`) | Reverted on the Windows 11 ARM64 VM: sending the wait back to the blocking thread (m7-blocking-thread, run wtx-wintest-4) turned `crates/tun/tests/wintun.rs::a_waiting_read_is_woken_by_the_runtime_thread` red; arming a wait that is still armed (m8-armed-twice in mio, wtx-wintest-2) turned `crates/tun/tests/wintun.rs::a_cancelled_read_leaves_the_device_readable` red; delivering no event on a signal (m10-no-wake in mio, wtx-wintest-3) turned `crates/tun/tests/wintun.rs::removing_the_adapter_ends_a_waiting_read` and `crates/tun/tests/wintun.rs::disabling_the_device_ends_a_waiting_read` red. Taking away the signal sent before the session ends (m6-disable-silent) left the latter green, because the driver signals the event too as the session ends, so no test tells that line apart |
| tun-rs | A wintun adapter's requested GUID follows the name of each create attempt | wintun takes a random GUID unless one is requested, so Windows filed every TUN start as a new network. The name of an unnamed adapter is chosen inside the create loop, which tries the next `tun<N>` after a failure, so a GUID set before the loop cannot follow it | One Windows network profile and interface identity across TUN restarts, and an unnamed TUN that still starts when its first name cannot be created | none: the derivation is Concord's, as sing-tun `611d83b7` `tun_windows.go:763-769` | API: `crates/tun/tests/wintun.rs::an_adapter_keeps_the_guid_of_its_name_across_recreation`. Reverted on the Windows 11 ARM64 VM (run wguid-wintest-5): choosing the name and its GUID before the loop turned `crates/tun/tests/wintun.rs::an_unnamed_adapter_that_cannot_be_created_takes_the_next_name` red |

## boring 5.4.0

The package archive checksum is `7227623e47342428b893b9401d85cae09c4656aecaae524206652e8f6a6246c4`.

- `src/ssl/mod.rs`: `SslRef` gains `has_pending`, `read_sequence`, `write_sequence`, `shutdown_state` and
  `key_block`, read-only wrappers over `SSL_has_pending`, `SSL_get_read_sequence`, `SSL_get_write_sequence`,
  `SSL_get_shutdown`, and `SSL_get_key_block_len` with `SSL_generate_key_block`. `concord-tls` reads them once per
  connection, when a finished BoringSSL handshake hands its keys and sequence numbers to the directional record layer
  (`crates/tls/src/boring_backend.rs` `record_state`). The release wraps none of them on `SslRef` (`get_shutdown` is
  on `SslStream` and takes `&mut self`), so tls otherwise needs `boring-sys` and `unsafe`. No upstream PR is planned.

## cpufeatures 0.3.1

The package archive checksum is `5ca28b0ae3115b884660db4118d803791fd6756b6e88f39c0f3f7859060d7566`.

- `Cargo.lock`: registry lockfile omitted; the workspace uses its root lockfile.
- `src/aarch64.rs`: on Windows, `new!` detects `aes`, `sha2` and `sha3` with `IsProcessorFeaturePresent` from
  `kernel32` and answers `false` for `dit` and `sm4`, which Windows does not report. Every other target expands as in
  the release. The Concord test holds the three answers to what `std::arch::is_aarch64_feature_detected!` says.

## gotatun 0.10.2

The package archive checksum is `5e37c2134d46523ed5b3c4bbdb578225e2e7379d03aea65baef41584725b1991`.

- `src/device/mod.rs`, `src/udp/buffer.rs`: the outgoing task encrypts the group its IP device already returned and
  publishes each contiguous group of same-family packets to the existing UDP queue. Each group stops at the smaller of
  the transport batch limit and the channel capacity. Reserving one channel slot per packet keeps backpressure in packet
  units. The producer fills these slots without awaiting between sends. The UDP task can still drain concurrently.
  An isolated IP packet, a transport that sends one packet at a time, and packets from timers or the receive task use
  the usual single enqueue. This follows wireguard-go's batch handoff between the device reader, encryption and sender
  (`device/send.go` in metacubex/wireguard-go `a6cecdd7`). Upstream gotatun queues each packet as it encrypts it.
- `Cargo.toml`, `src/device/daita/events.rs`, `src/device/daita/hooks.rs`, `src/device/integration_tests/mod.rs`, `src/noise/handshake.rs`, `src/noise/index_table.rs`, `src/noise/mod.rs`, `src/noise/rate_limiter.rs`, `src/noise/timers.rs`:
  built on `aead` 0.6, `blake2` 0.11, `chacha20poly1305` 0.11, `hmac` 0.13, `x25519-dalek` 3 and
  `rand` 0.10, the releases the rest of the workspace uses, with the call sites moved to their APIs and no direct
  `rand_core` dependency. `IndexTable` implements `Clone` by hand, because rand 0.10's `StdRng` is not `Clone`. The
  public API changes with them: `gotatun::x25519` re-exports x25519-dalek 3, and the generator bounds of `IndexTable`
  and `Tunn` are rand 0.10's. `daita` keeps `rand` 0.9 as `rand09`, the version `maybenot` 2.2.2 takes. Upstream
  gotatun 0.10.2 is on the previous releases, which put a second copy of each of these crates in the binary.
  `src/device/integration_tests/` compiles only off macOS and Windows, so a change to its call sites is checked by
  `cargo xtask test-vendor gotatun` on Linux.
- `Cargo.toml`, `benches/`, `tests/`: the `[[test]]` and `[[bench]]` targets are removed with their sources.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

## h2 0.4.20

The package archive checksum is `7d29020232d6aa3fb1daca64c1127cf662cf97f254ae16c18c05b8ab635fc118`.

- `src/proto/streams/streams.rs`: a client ignores HEADERS, and refunds and ignores DATA, on forgotten streams it
  initiated, matching the pinned Go HTTP/2 client's cancellation handling. The bounded reset history can discard a
  canceled stream before its in-flight response DATA arrives; turning that DATA into new protocol-error resets
  otherwise exhausts the connection's local-error budget. Future stream IDs and the server path retain their
  errors. Ignored non-final DATA retains the existing framing guard and releases its accounting immediately, since
  no payload is buffered. Reset limits, flow-control limits and empty non-final DATA limits are unchanged.
  Workspace transport tests cover delayed DATA after cancellation beyond the reset-history bound, connection
  flow-control refunds, connection reuse, unsolicited DATA and the empty-frame guard. Upstream h2 has no
  equivalent as of 0.4.20.
- `src/share.rs`, `src/proto/streams/streams.rs`, `src/proto/streams/prioritize.rs`: `SendStream::poll_drained` is
  ready once none of the stream's queued DATA waits for the connection (`buffered_send_data` is 0) or the stream is
  closed; `Prioritize::pop_frame` wakes the stream's send task when it takes the last queued bytes. Upstream's
  `send_reset` and the reset a dropped stream schedules both discard queued DATA, so a caller that ends a stream
  with RST_STREAM instead of END_STREAM has no way to send its last writes first. `h2io::H2Body::without_half_close`
  waits on it before its reset; on a split-I/O connection, which the NaiveProxy outbound now uses, direct writes
  queue no DATA and it is ready at once, so it only matters for such a tunnel on a plain connection, which no
  outbound opens today. `crates/transport` tests check that every byte written before the shutdown reaches the
  server ahead of the reset on both connections, and that a peer granting no window gets the reset after the drain
  limit. A direct write the peer grants no window waits in `poll_write_direct`, as a queued write waits for
  capacity: nothing bounds it short of the connection closing or failing `h2io`'s liveness check, which runs only
  ahead of a new stream and passes while the peer keeps sending. Go's HTTP/2 client (`metacubex/http v0.1.8`
  `h2_bundle.go:9315-9350` `awaitFlowControl`) and Chromium's `SpdyStream` likewise leave a write waiting for peer
  window unbounded while the connection stays alive.
- `src/client.rs`, `src/share.rs`, `src/codec/mod.rs`, `src/codec/framed_write.rs`, `src/proto/mod.rs`, `src/proto/direct_writer.rs`, `src/proto/connection.rs`, `src/proto/go_away.rs`, `src/proto/ping_pong.rs`, `src/proto/settings.rs`, `src/proto/streams/mod.rs`, `src/proto/streams/streams.rs`, `src/proto/streams/send.rs`, `src/proto/streams/prioritize.rs`, `src/proto/streams/recv.rs`:

  opt-in client split-I/O handshake (`client::Builder::handshake_split(read, write)`), `SplitConnection` accessors behind the `unstable` feature, for the upstream suites (`set_target_window_size`, `set_initial_window_size`, `max_concurrent_send_streams`), and synchronous direct DATA write (`SendStream::poll_write_direct` / `poll_flush_direct`; the 15 files listed here differ from `h2 0.4.20` by +2,274/-311 lines in total, other patches to them included). Existing `client::handshake`, `server`, and `SendStream::send_data` paths behave as before. `proto::Connection` and `SplitConnection` share `ConnectionInner` for what does not depend on I/O (its construction, the window and settings accessors, the closing error, the dispatch of a received frame, the pending PING, PONG, SETTINGS and refusal frames, and the two GOAWAY decisions, whose order is upstream's, unlike the shared writer, its queues and its wakeups, which are Concord's; both deref to it), and `client::Builder` builds the `proto::Config` and applies the receive limits for both handshakes, so the two connections differ only in `poll` and their write paths. `SplitConnection` keeps `FramedRead<R>` exclusively on the connection task (so queued DATA does not stall incoming frames; a pending control frame is still written before more is read, as upstream does), while `FramedWrite<W>` is shared through `DirectWriter` under a short mutex guarding only non-blocking polls. Each direct write checks RFC 9113 stream-open/HEADERS order (HPACK encoding runs inside the writer lock), peer stream+connection flow control, and an empty encoder, sends at most one DATA frame bounded by `min(len, peer_max_frame_size, peer_window)` tagged with `Prioritized::is_direct` (so `Prioritize::reclaim_frame_inner` drops direct DATA frames directly without a sideband flag), prioritizes connection control frames, and flushes inline when non-blocking. Any in-flight frame buffered in `sink` is owned by `sink` itself (tracked by `flush_pending` and monotonic `flush_seq`), and the shared flush and control-frame polls of `sink` use a connection-scoped `IoFanout` waker (the handshake and the `Closing` shutdown use the caller's own) so multiple tasks never steal each other's single `AsyncWrite` readiness waker; `SplitConnection` (for control frames, stream queues, and `Closing`, which flushes already-buffered frames such as EOS in `poll_shutdown` before shutting the streams out and calling `sink.shutdown`) and any sibling stream can therefore finish flushing it without waiting on a caller that abandoned a `Pending` write while keeping `SendStream` alive. Completing a flush wakes satisfied `poll_flush_direct` waiters and, once `sink` becomes idle, wakes any parked `SplitConnection` along with queued `poll_write_direct` waiters so neither an abandoned write future ahead in the queue nor an idle early-return on the connection task can strand following sibling streams. `poll_write_direct` returns `Ready(0)` on empty non-EOS writes even while a frame is mid-flush, flushes any residual frame before invoking `make_buf` (so `Pending` consumes zero caller bytes and callers can safely cancel or replace their buffer), and returns `Ready(n)` once the new frame is accepted into `sink` (waking `SplitConnection` to finish any partial flush on `WouldBlock`; a write error in that same call still returns `Ready(n)` and reaches the next flush or write); `poll_flush_direct` waits until `flush_seq` reaches the stream's target. In `src/proto/direct_writer.rs` the sink is held with its phase (`Open`, `Closing`, `ConnOnly`) and the state of its in-flight flush (all gone once dead), only `Open` taking direct writes, `poll_write_direct` and `poll_flush_direct` callers wait in separate queues, and `release` alone decides who an idle sink wakes. There the connection task flushes through `poll_flush_sink_for_conn`, which records the `IoFanout` epoch it is watching, and streams through `poll_flush_sink`; both share one flush that reclaims the frame and advances `flush_seq` only on success, and `src/proto/connection.rs` maps its result in `flush_split` and hands the writer on in `finish_split`. Fatal write I/O errors record `conn_error` under `writer -> streams` lock order before `drop_sink` takes the `FrameSink` and drops it outside the mutex (closing the write half immediately even while `SendRequest` or `SendStream` handles remain alive, matching non-split `Connection::drop` and Go `ClientConn.closeConn`), and wakes the connection, flush/queued waiters, and flow-control waiters (`recv_eof`); the first `DirectWriter::lock` to find the mutex poisoned drops the writer and wakes whoever waits on it, so a panic under the lock can neither spread to other callers nor defeat write-half close, and the connection task fails the streams when it next needs the writer; a terminal read error likewise closes the write half as `SplitConnection::poll` returns; non-I/O protocol errors in `poll_control_frames` (such as `FLOW_CONTROL_ERROR` from `apply_remote_settings` or `ENHANCE_YOUR_CALM` from `count_pending_refusal`) likewise record `conn_error` before `shut_out_streams` moves to `ConnOnly` and wakes waiters while keeping `FrameSink` intact so already-buffered control frames, `GOAWAY`, and `shutdown` still flush before closing. Upstream `hyperium/h2` 0.4.20 couples `FramedRead` and `FramedWrite` over a single `T: AsyncRead + AsyncWrite` driven only by `Connection::poll` through an in-memory `pending_send` buffer (`DEFAULT_MAX_SEND_BUFFER_SIZE = 400 KiB`), with no split-I/O or caller-driven direct write API (unlike Go's `x/net/http2` / `metacubex/http` `ClientConn.wmu`). Workspace `h2io` tests verify partial-write/WouldBlock framing, interleaved control frames, HPACK/HEADERS ordering, mid-frame drop/cancel, abandoned `Pending` writes without stalling control/siblings/`Closing`, contract-correct `AsyncWrite` buffer replacement and empty writes mid-flush, poisoned-mutex close recovery, read-half `ConnectionReset` teardown, periodic PING timeout, I/O error and protocol-error `SETTINGS ACK` + `GOAWAY` ordering under single- and multi-thread runtimes, remote error `GOAWAY` with lower `last_stream_id`, 200 concurrent stream closes, immediate write-half close and active-flush/window-waiter wakeups on connection drop, multi-stream fairness, and WINDOW_UPDATE parity with the plain client on download.
- `src/client.rs`, `src/codec/mod.rs`, `src/codec/framed_write.rs`, `src/proto/streams/streams.rs`, `src/proto/streams/recv.rs`:
  the split-I/O handshake buffers the client preface, SETTINGS and the connection WINDOW_UPDATE and sends them in
  one write, as Go's HTTP/2 client does (`net/http/internal/http2/transport.go` in Go 1.27.3,
  one `Flush` after the three) and as naiveproxy `v154.0.8037.49-5` and sing-box `v1.15.0-alpha.13`'s cronet client
  were seen to (one TLS record, the first HEADERS in the next). Before, the preface went out on its own, SETTINGS in a second write and the
  WINDOW_UPDATE with the first request; `client::handshake` still works that way, as upstream does.
  `h2io::tests::split_handshake_writes_preface_settings_and_window_update_at_once` checks the one write.
- `src/ext.rs`, `src/client.rs`, `src/proto/streams/streams.rs`, `src/frame/headers.rs`, `src/frame/priority.rs`:
  a client request may carry an `ext::StreamPriority { dependency, weight, exclusive }` extension; its HEADERS frame
  then sets PRIORITY and carries the five priority octets (RFC 9113 §6.2), as Chromium's requests do. Upstream sends
  no priority on requests and `Streams::send_request` clears every extension, so the priority is taken out before the
  clear. A request without the extension is encoded as before. `h2io::tests::a_request_carries_its_priority_and_raw_values_where_huffman_is_longer`
  checks the octets; the NaiveProxy outbound chains the dependency as Chromium's `Http2PriorityDependencies` does.
- `src/hpack/encoder.rs`: a string literal is Huffman-coded only when that is shorter than the raw octets, as Go's
  hpack and Chromium's HPACK encoder decide; upstream always Huffman-codes. This changes every h2 outbound and the
  server's responses, but only the bytes of values whose Huffman form is not shorter (such as `CONNECT`, or values of
  characters the code spends 8 bits or more on), which now go out raw; a decoder reads both. `h2io` tests check a
  raw value; the transport's gun, xhttp and h2mux interop tests run against it.
- `src/hpack/encoder.rs`, `src/hpack/table.rs`, `src/codec/mod.rs`, `src/codec/framed_write.rs`, `src/client.rs`:
  `client::Builder::index_pseudo_headers(false)` keeps pseudo-headers other than `:authority` out of the HPACK
  dynamic table (sent from the static table or as literals without indexing), as Chromium's encoder does (quiche
  `HpackEncoder::DefaultPolicy`). The default, `true`, indexes them as upstream does.
  `h2io::tests::pseudo_headers_other_than_authority_can_stay_out_of_the_dynamic_table` checks both.
- `src/share.rs`, `src/proto/streams/streams.rs`, `src/proto/streams/send.rs`, `src/proto/streams/prioritize.rs`, `src/proto/streams/stream.rs`, `src/frame/reset.rs`:
  `SendStream::send_reset_padded(reason, padding)` resets a stream as `send_reset` does, first writing an empty DATA
  frame with END_STREAM and PADDED whose payload is `padding` octets (the pad-length octet included), when both
  flow-control windows hold it and the connection window holds at least 72 octets; the padding counts against both
  windows. This is how Chromium cancels a stream (`SpdySession::EnqueueResetStreamFrame`, naiveproxy
  `v154.0.8037.49-5`), except that Chromium checks and charges only the connection window; padding counts against
  the stream's window too (RFC 9113 §6.9.1), so a stream without room for it gets only the reset. The DATA rides in
  the queued `Reset` frame so the two go out together. `send_reset` is unchanged. `h2io` tests check the frame, the 72-octet floor and the reset that follows.
- `src/share.rs`, `src/lib.rs`: `SendStream::reset_handle` returns a `ResetHandle` that resets the stream as
  `send_reset` does, held apart from the `SendStream`; it holds a reference to the stream, as the `SendStream` and
  the `ResponseFuture` do. sing-mux's h2mux cancels a CONNECT whose response misses its deadline through the
  request's context (sagernet/sing-mux `caf09fe3` `h2mux.go:203-235`) while the caller keeps writing on its pipe;
  upstream h2 resets a stream only through the `SendStream`, which Concord's body writer holds, or by dropping every
  reference to it. `singmux::h2mux` gives the handle to the task that owns the open, which resets the stream when the
  open fails, also after the writer has sent END_STREAM. `singmux::h2mux` tests check that the peer sees the CANCEL
  on a stream nobody polls, with and without its write half shut down.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

Upstream tests run through `cargo xtask test-h2` (passing `--target-dir` explicitly so `vendor/h2/target`
is never created): `vendor/h2` unit and doc tests run `--locked` using `vendor/h2-tests/h2-unit.Cargo.lock`
patched onto Concord's vendored `tokio` and `mio`, and the `hyperium/h2` `v0.4.20` integration suite in
`vendor/h2-tests/` runs `--locked` in both stock and `--features split-client` modes (all 11 client targets
plus Concord's `concord_split_order` wire-order test). 11 of the 12 upstream test files under
`vendor/h2-tests/h2-tests/tests/` are kept verbatim; `h2-tests/tests/hammer.rs` connects over an
in-memory `tokio::io::duplex` stream instead of 5,000 loopback TCP dials per mode so concurrent
runs do not fill macOS's 16,384 ephemeral ports with `TIME_WAIT` sockets (`EADDRNOTAVAIL`), while
keeping `N = 5000` and all assertions unchanged. Harness changes under `vendor/h2-tests/` to replay
on a 0.4.x upgrade are `Cargo.toml`, `Cargo.lock`, `h2-unit.Cargo.lock`, `h2-support/Cargo.toml`,
`h2-support/src/lib.rs`, `h2-support/src/prelude.rs`, `h2-support/src/split_client.rs`, `h2-tests/Cargo.toml`,
`h2-tests/tests/hammer.rs`, and Concord's `h2-tests/tests/concord_split_order.rs` (which pins `SplitConnection`'s `SETTINGS ACK`-before-`HEADERS`
wire order byte-for-byte). `test-h2` skips only known intentional divergences and missing registry fixtures:
- 382 unit tests (`hpack::test::fixture::*`): crates.io omits the 58 MB `fixtures/hpack/` directory.
- 6 unit tests (`test_encode_method_patch`, `test_encode_indexed_name_literal_value`,
  `test_encoding_headers_with_same_name`, `test_evicting_headers_when_multiple_of_same_name_are_in_table`,
  `test_max_size_zero`, `test_nameless_header_at_resume`) and `codec_write::server_settings_header_table_size`:
  assert always-Huffman encoding on literals whose Huffman form is not shorter, which the Huffman-only-when-shorter
  patch intentionally encodes raw.
- 5 integration tests (`client_request::rogue_server_reused_headers`,
  `flow_control::padded_data_on_forgotten_stream_releases_connection_capacity`,
  `stream_states::skipped_stream_ids_are_implicitly_closed`, `stream_states::rst_stream_expires`,
  `stream_states::rst_stream_max`): expect `RST_STREAM(STREAM_CLOSED)` on forgotten client streams, which
  the forgotten-stream patch intentionally ignores (after refunding connection flow control).
- 9 `tokio_test::io::Mock` tests in `--features split-client` mode only (`client_settings_header_table_size`,
  `recv_invalid_server_stream_id`, `send_data_without_requesting_capacity`,
  `single_stream_send_extra_large_body_multi_frames_multi_buffer`, `send_recv_headers_only`, `send_recv_data`,
  `send_headers_recv_data_single_frame`, `recv_trailers_only`, `send_trailers_immediately`): assert stock
  `Connection`'s write order (`HEADERS` before `SETTINGS ACK`), whereas `SplitConnection` flushes control
  frames first; for `client_settings_header_table_size`, applying remote `SETTINGS_HEADER_TABLE_SIZE = 0`
  when sending `SETTINGS ACK` ahead of stream 1 also changes stream 1's `HEADERS` bytes (emitting the `0x20`
  size update and unindexed `:authority` on the first request). `concord_split_order.rs` pins both the
  ACK-first wire order and the table-size-zero non-indexing behavior byte-for-byte.

## mio 1.2.4

The package archive checksum is `1788edb87fdc09c7e26304471e2f5be8cdefb1b6930d6e3985fc02ff53bf86ee`.

- `src/sys/unix/selector/epoll.rs`: on Linux (excluding Android and OHOS), a timed `select` invokes `epoll_pwait2` with a
  nanosecond `__kernel_timespec` (`{ i64, i64 }`), falling back permanently to `epoll_wait` after `ENOSYS` or `EPERM`.
  Android and OHOS keep `epoll_wait` because app seccomp policies can terminate the process with `SIGSYS` on
  `epoll_pwait2` before any fallback can run. Other Linux environments that kill the process on this call remain
  unsupported. Regression contract: `crates/platform/tests/timer_deadline.rs`.
- `Cargo.lock`: registry lockfile omitted; the workspace uses its root lockfile.
- `src/sys/windows/hires_timer.rs`, `selector.rs`, `mod.rs`, `overlapped.rs`, `Cargo.toml`: a timed `select` arms a
  high-resolution waitable timer and associates it with the completion port through `NtAssociateWaitCompletionPacket`,
  so the wait ends at its deadline instead of on the system tick that `GetQueuedCompletionStatusEx`'s own timeout
  follows. This is the default path of Go 1.27.3's poller (`reference-choices.md`, Reference by area): `netpoll`
  queues the timer for any positive delay (`runtime/netpoll_windows.go:167-174`) and keeps its millisecond timeout
  on the call as the bound (`:182-197`); `netpollQueueTimer` cancels, sets and associates (`:251`, `:259`, `:264`);
  each M gets the timer and packet whenever `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` and
  `NtCreateWaitCompletionPacket` exist (`runtime/os_windows.go:871-878`), and `timeBeginPeriod` is only the
  fallback without them (`osRelax`, `:380-386`). One timer per selector suffices because one thread polls at a time.
  The packet carries `CALLBACK_KEY` and an `Overlapped` whose callback adds no event, so it only ends the wait and
  never reaches the caller as a token. Re-arming first cancels the previous association with
  `NtCancelWaitCompletionPacket(.., TRUE)`, which also drops a packet already queued for it; only when that cancel
  returns `STATUS_PENDING` (the packet is being delivered) can a late packet end a later wait early, with no event,
  and the caller then sees an early timeout and waits again for its own deadline. An untimed wait cancels the
  association, so an idle poller is not woken; Go leaves it armed. Go also re-arms on every timed wait
  (`netpoll_windows.go:174`); here a wait whose deadline lies less than 1 ms after the armed one keeps the armed
  timer, since a request-response loop waits on the same tokio deadline again and again. Re-arming every time cost
  15-22% more client CPU per `udp-rr` transaction on the Windows VM (`clw_hrt_c2b` direct and ss-aes128, `clw_hrt_c1`
  hysteria2-brutal), measured while tokio still rounded deadlines to whole milliseconds. With the tokio wheel row's
  nanosecond deadlines, each wait recomputes the same deadline from a fresh clock read; one that lands microseconds
  before the armed deadline re-arms, and how much of the saving remains is not measured. Without the high-resolution flag (before Windows
  10 1803) the selector waits as the release does. `windows-link` declares the three ntdll calls, which
  `windows-sys` does not; `Overlapped::new` is built without `os-ext`.
- `src/sys/windows/overlapped.rs`, `selector.rs`, `iocp.rs`, `afd.rs`, `hires_timer.rs`: the low two bits of a
  completion key say who submitted the packet, and `selector::dispatch` checks each kind against its own proof before
  it reads `lpOverlapped`. `00` is a `ConnectEx` under the address of its operation, which must equal `lpOverlapped`;
  `01` is `CALLBACK_KEY`, which only the timer's wait packet, a `HandleWait`'s and a pipe's self-posted event carry (we submit all three
  ourselves on a port nobody else posts to, and no handle is associated under that key); `11` is a pipe, the address
  of its `Inner` plus `PIPE_TAG`, whose `lpOverlapped` must be one of that `Inner`'s connect, read or write slots
  (`named_pipe::owns`, arithmetic only); `10` is `AFD_KEY` (`lpOverlapped` is a socket state) and is handled before
  `dispatch`. The kinds are never tried against each other's proof. Any other packet is another party's I/O on a handle
  mio holds, such as an operation on a duplicate of an imported pipe or of a connected socket, and is dropped unread by
  both `feed_events` and the drain in `SelectorInner::drop`. A key is only as good as the memory it names. A pipe's `Inner` removes its handle from the port before it is freed
  (`iocp::leave_port`, Go 1.27.3 `internal/poll/fd_windows.go:514-541`), reached only when no packet of ours is owed,
  since each owes one reference. Removal fails while I/O is in progress on the file, even through another handle; then
  the allocation is kept for good (its contents are dropped, and only a `Weak` held by the object itself can keep a
  block whose strong count is zero), so the old key names memory that is ours and never reused, and no foreign
  `OVERLAPPED` can be inside it. That costs one `Inner` block per such pipe, and nothing bounds their number. A
  `ConnectEx`'s socket belongs to its source, which closes it without leaving the port; closing the last handle ends the
  association, and the packet's reference keeps the operation allocated until the driver takes the packet. One case is
  left: a handle to the same socket made elsewhere (`from_raw_socket` of an imported socket that was duplicated)
  keeps the association after the source closes its own, so I/O started through it queues a packet under the freed
  operation's key, and `dispatch` reads that packet as ours if its `OVERLAPPED` sits exactly at the address the
  allocator gave out again. Accepted, not guarded: it takes an imported and duplicated socket, a foreign `OVERLAPPED`
  at that address and a packet that reaches this port, and every socket Concord connects is created inside tokio and
  duplicated by no one. Upstream `mio` 1.2.4 dispatches every odd key to the callback it reads from `lpOverlapped`, so such a
  completion would be called as one of ours; it also draws a fresh key per AFD helper and per pipe, which nothing
  reads. Go checks an operation's identity before it hands a completion to the runtime and keeps the `pollDesc` its
  key names alive (`runtime/netpoll_windows.go:65-83`, `:208-223`; `internal/poll/fd_windows.go:485-492`).
- `src/sys/windows/handle_wait.rs`, `mod.rs`, `selector.rs`, `src/lib.rs`: on Windows with `os-ext`,
  `mio::windows::HandleWait` is an `event::Source` for a waitable handle. `arm` associates a wait completion packet
  of its own with the selector's port and the handle (the ntdll calls `hires_timer` declares), under `CALLBACK_KEY`
  with an `Overlapped` whose callback reports one readable event for the registered token; it does nothing while an
  association is outstanding. When the handle was already signaled it cancels the queued packet and returns `true`.
  This is how sing-tun's Go stack waits for wintun's read event (`95b95fdbf4fc` `stack_go_io_windows.go:120-139`,
  `:145-154`, `internal/afd/afd_windows.go:178-193`). The association owns one reference to the wait's allocation;
  the callback releases it, and `deregister` or drop releases it only when `NtCancelWaitCompletionPacket(.., TRUE)`
  returns `STATUS_SUCCESS`. Any other status leaves it, so the worst case is one small block leaked at teardown and
  never a delivery into freed memory; a packet that arrives after `deregister` reports no event.
  Contracts: `crates/platform/tests/handle_wait.rs`.
- `src/sys/windows/connect_ex.rs`, `mod.rs`, `src/lib.rs`: on Windows, `mio::ConnectEx` is an `event::Source`
  whose interest must include `WRITABLE` and which reports only that, and it owns a TCP socket. `register` queries `ConnectEx` per socket (`WSAID_CONNECTEX`),
  associates the socket with the selector's completion port under its operation's key, binds it if unbound and
  submits. The completion packet owns one `Arc` of the operation and its callback takes it back, so dropping the
  source frees nothing the kernel can still write, and dropping a source whose connect is pending cancels it and closes the socket; `SelectorInner::drop` hands queued packets to the same callback,
  and an operation whose packet is not queued by then stays allocated, as upstream's AFD and named-pipe operations do.
  The token gets one writable event and a deregistered one gets none. `finish` takes the source by value and hands
  the socket out in only two states: untouched after `is_fallback` (no extension function, already on a port or not
  overlapped), or connected. For that it takes the error from `WSAGetOverlappedResult` and `WSAGetLastError` (Go
  1.27.3 `internal/poll/fd_windows.go:303-338`) once the writable event has come, or at once when `ConnectEx`
  succeeded at submission (`is_pending` is false), sets `SO_UPDATE_CONNECT_CONTEXT` and removes the port association
  with `FileReplaceCompletionInformation` (`fd_windows.go:514-541`), so a connected socket is as `connect()` leaves
  it. The source owns the socket until `finish` hands it out, so an error from `finish`, a `register` that
  failed after the socket joined (`finish` on that source returns `NotConnected`) and a dropped source or connect all
  end the same way: when the failed source is consumed or dropped, it cancels what is still pending (`CancelIoEx`)
  and closes the socket at once, not when the driver takes the packet, and closing the last handle ends the port association. The packet's reference keeps only
  the operation, which is freed when the driver takes the packet (for a cancelled connect, the cancelled completion); a
  selector that is gone before then leaves that one block allocated, with no socket in it. An imported socket that already has `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` gets no packet when `ConnectEx` succeeds at
  once, so that operation's `Arc` is never reclaimed. For loopback targets `SIO_TCP_INITIAL_RTO` shortens the SYN
  retransmission wait on a closed port, with `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS` from Windows 10 build 16299 and
  one retransmission before it, ignoring failure (`net/fd_windows.go:141-165`,
  `internal/syscall/windows/version_windows.go:109-115`). Why: non-blocking `ws2_32!connect()` goes through
  `mswsock!SockAsyncThread`, which stalled concurrent short-lived TCP connects when combined with `IOCTL_AFD_POLL`
  across two or more CPUs in the Windows VM reproducer and the proxy deciding benchmark. Upstream `mio` 1.2.4 has no
  `ConnectEx` path; this follows Go 1.27.3's Windows dialer (`net/fd_windows.go:122-185`). Contracts:
  `mio::sys::windows::connect_ex::concord_tests` and `crates/platform/tests/windows_connect_ex.rs`.
- `src/sys/windows/named_pipe.rs`: a pipe registers its handle under the address of its `Inner` plus `PIPE_TAG` and
  counts as registered only once the system took the handle (upstream publishes the port first, so a refused handle
  looks registered on the next attempt). `register` refuses a handle that skips its completion packet on success
  (`FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`, read with `FileIoCompletionNotificationInformation`), because connect, read
  and write each count on a packet for every call that does not fail; Go 1.27.3 reads the same flag and follows it
  (`internal/poll/fd_windows.go:469-483`, `waitOnSuccess`), which mio's three paths would each have to do. `connect`
  returns `WouldBlock` before submitting anything while the pipe has no token, as its documentation promises (upstream
  submits first, and a pending `ConnectNamedPipe` then holds an `Arc<Inner>` no selector will return), and holds the
  pipe's lock through the submission. It keeps a reference for the completion packet whenever the call leaves one (a
  pending request or a call that succeeded at once) and finishes locally when a client is already connected, where
  upstream folds both into one result and so reclaims a reference for a packet that never comes or for none. `connecting`
  lives under the same lock: `connect_done` reads the operation's result, publishes any error and only then frees the
  `connect` slot. `post_registered` starts nothing once the pipe has no token, so a connect that completes after
  `deregister` returns its packet's reference and starts no read (upstream starts one that nothing consumes). A write
  already accepted still finishes. Registering announces what the user can take at that moment (a stored read result or error, a stored write error, a pipe that can be written), not only what changed since the pipe was last announced, so a completion taken while the pipe had no token is reported by the next `register` (upstream skips it when the pipe already holds a result). Every call that starts native I/O (`connect`, the first read, the read after data or
  an error was taken, a write, the rest of a partial write, and the read after a connect completes) first upgrades the
  pipe's `Weak` to its selector and keeps that reference until the pipe's lock is released, so a pipe whose selector is
  gone starts nothing and holds no reference that nobody could return: `connect` and `write` return `WouldBlock`, a read
  returns what it already holds, the rest of a partial write is reported as `BrokenPipe`, and the drain in
  `SelectorInner::drop` takes back the packets already queued but starts no I/O. The last strong reference to the
  selector is never dropped under the pipe's lock, because the selector's drop runs completion callbacks that take
  it. A completion that arrives after the last drain, for I/O already submitted, is taken by no one. The pipe holds its selector weakly and posts a readiness event only after upgrading
  that reference, which it keeps until `post` returns and drops outside the pipe's lock; a pipe that outlives its
  selector posts nothing (upstream keeps the port alive and posts into it, leaking the pipe and the port). The
  self-posted packet carries the flags and `CALLBACK_KEY`; `event_done` reads the token of the registration at that
  moment, so a deregistered or re-registered pipe gets no event under its old token and the token loses no bit to a
  shift. `Inner::drop` removes the handle from the port before it closes (see the completion key entry). Contracts:
  `mio::sys::windows::named_pipe::concord_tests::a_handle_the_port_refused_is_not_registered`,
  `a_pipe_that_outlives_its_selector_posts_nothing`, `a_packet_that_is_not_the_pipes_is_dropped_unread`,
  `a_pipe_that_is_gone_has_left_the_port_for_the_other_handles_to_it`,
  `a_packet_for_a_pipe_that_could_not_leave_the_port_is_dropped_unread`,
  `a_pipe_that_skips_its_packet_on_success_is_refused`, `a_connect_to_a_pipe_that_has_its_client_needs_no_packet`,
  `a_pipe_whose_selector_is_gone_starts_no_io`, `the_last_read_of_a_pipe_whose_selector_is_gone_starts_no_read`,
  `a_connect_that_completes_as_the_selector_goes_starts_no_read`,
  `a_completion_drained_as_the_selector_goes_posts_nothing`, `a_read_that_completed_while_unregistered_is_announced_on_register`,
  `a_write_that_failed_while_unregistered_is_announced_on_register`,
  `connect_before_register_is_would_block_and_submits_nothing` and
  `a_completion_after_deregister_starts_no_read`.
- `src/sys/windows/named_pipe.rs`: a successful `disconnect` ends what the pipe holds for the client that left, under
  the pipe's lock: a read result (whole or partly taken), a stored read or write error and an untaken connect error are
  dropped, and a read, write or connect still in flight becomes `Orphaned`, so its packet only returns the slot and its
  buffer and its result goes to nobody (a write is not continued). While a slot is `Orphaned`, `read` and `write`
  return `WouldBlock` and start nothing; the returned read slot starts the next client's read if one is connected,
  and the returned write slot announces the pipe writable so its caller tries again. A `connect` made while the ended
  request's packet is out returns `WouldBlock` and is kept as `Queued`; that packet then submits it on the same
  `OVERLAPPED` under the same lock, and only this request's own completion announces the pipe writable or gives
  `take_error` a result. The connect state and its error are one value, so an error is always the current request's.
  Observable change for direct mio users: `take_error` returns `WouldBlock` while a request is in flight (upstream
  returns `Ok(None)`), because a writable event from the read or write slot must not be taken for a connection; Tokio's
  `NamedPipeServer::connect` retries `connect` on writability and does not use `take_error`. Dropping the pipe ends its connect
  request the same way `disconnect` does, under the same lock, and clears its token, so a queued request is never
  submitted and a slot returned later starts no read for a pipe that is gone; a native connect still out is cancelled
  as upstream does.
  `ERROR_PIPE_NOT_CONNECTED`, which a read gets between `disconnect` and the next connect, means no client yet, as
  `ERROR_PIPE_LISTENING` does. Upstream `mio` 1.2.4 only calls `DisconnectNamedPipe`, so the next client of the same
  instance reads the previous client's prefetched bytes, end of file or error, gets its write error, receives the rest
  of its write, or sees its failed connect through `take_error`. Go 1.27.3 has no prefetch to carry over: `FD.Read`
  hands the caller's buffer to `ReadFile` (`internal/poll/fd_windows.go:595-621`). Contracts:
  `mio::sys::windows::named_pipe::concord_tests::what_the_last_client_left_unread_is_not_the_next_clients`,
  `a_read_whose_packet_is_queued_at_disconnect_is_not_the_next_clients`,
  `the_last_clients_end_of_file_is_not_the_next_clients`,
  `a_read_in_flight_at_disconnect_leaves_nothing_for_the_next_client`,
  `a_connect_in_flight_at_disconnect_answers_nobody`,
  `a_connect_made_while_the_ended_one_is_out_goes_out_after_it`,
  `a_connect_queued_when_the_pipe_is_dropped_never_goes_out`,
  `a_read_slot_returned_after_the_pipe_is_dropped_starts_no_read`,
  `a_write_in_flight_at_disconnect_is_not_continued_to_the_next_client` and
  `the_last_clients_write_error_is_not_the_next_clients`.
- `src/sys/windows/named_pipe.rs`: `Inner::schedule_write` no longer calls a second `mem::forget(me.clone())` when
  `Inner::maybe_schedule_write` returns `Ok(Some(_))` (immediate completion of a continuation write after a partial
  overlapped write). `maybe_schedule_write` already forgot the single `Arc<Inner>` reclaimed by `write_done` for that
  IOCP completion packet; upstream `mio` 1.2.4 forgot a second `Arc<Inner>` in `schedule_write`, permanently leaking
  `Inner` (its pipe handle, buffer pool, and IOCP association) on every immediate continuation write. Contract:
  `mio::sys::windows::named_pipe::concord_tests::schedule_write_immediate_completion_does_not_leak_inner_arc`.
- `src/sys/windows/named_pipe.rs`: `Inner::read_overlapped` accepts `&mut [MaybeUninit<u8>]` instead of `&mut [u8]`,
  and `Inner::schedule_read` passes `buf.spare_capacity_mut()` (asserting `buf.is_empty()` in debug builds) instead of
  fabricating an uninitialized `&mut [u8]` via `slice::from_raw_parts_mut(buf.as_mut_ptr(), buf.capacity())` (undefined
  behavior in upstream `mio` 1.2.4). `read_done` asserts `transferred <= buf.capacity()` before calling
  `buf.set_len(transferred)` on completion (`Ok` and `ERROR_MORE_DATA`). Contract:
  `mio::sys::windows::named_pipe::concord_tests::read_overlapped_fills_maybe_uninit_spare_capacity_and_sets_len_on_completion`.

## quinn 0.11.12

The package archive checksum is `4051e23e9185c255a7e33ef59cdbca87a22d359052eecd22fc6b901fb37d9d11`.

- `src/endpoint.rs`, `src/endpoint/recv_buffer.rs`: receive scratch is leased from a thread-local cache only
  during `poll_socket`. Packets are already copied into owned `BytesMut`s before dispatch, so no scratch must
  survive the poll. Keeping the full batch/GRO scratch on each endpoint multiplies it by all live and closing
  endpoints, and the allocator can retain the freed pages after connection churn. One cached allocation per
  polling thread keeps the original payload, GRO and batch capacities without tying storage to endpoint count.
  The lease holds no cache borrow while a custom socket is called, supports reentrant polls, and frees normally
  if thread-local destruction has started. Contracts: `quic::receive_scratch_tests` and
  `crates/proxy/tests/quinn_recv_buffer.rs`.
- `src/connection.rs`: `MAX_TRANSMIT_DATAGRAMS` 20 → 80, the value proposed in n0-computer/noq#636. During bulk
  uploads, `ConnectionDriver::poll` calls `forward_app_events` (waking the relay writer into Tokio's LIFO slot)
  right before yielding on the datagram limit, so Tokio's `should_notify_others()` still sees two local runnable
  tasks and wakes a peer worker even after lone-yield suppression (`vendor/tokio`). Restoring 20 doubles
  `ctx_per_mb` (20 → 38 on `hysteria2`, 19 → 39 on `tuic`; by construction the 4× smaller pass cap implies ~4×
  as many yields per MB), raised core CPU per GB by 15–17%, and cut upload throughput by 6–7% on Linux arm64
  loopback. `MAX_TRANSMIT_SEGMENTS` stays at upstream's 10: a 40-datagram GSO packet cost the receiving Go
  server 30% more CPU per GB on a WAN upload than ten; quic-go never coalesces more than its ten-packet pacer
  burst.
- `src/endpoint.rs`: `RecvState::poll_socket` stamps each received batch with the time it was read, instead of the
  one `now` that `EndpointDriver::poll` took when the driver woke. A receive cycle runs until the socket is drained
  or the work limiter stops it, while connection tasks keep sending on other threads; an ACK for such a packet,
  read later in the same cycle, carried a time before the packet was sent, so the RTT sample saturated to zero,
  `min_rtt` stayed zero and BBR's delivery-rate samples grew without bound (Windows: every bulk connection of
  `clw_stats_1`). Upstream `main` (`8fe66c3`) still passes one `now` through `drive_recv` and `poll_socket`.
  quic-go stamps every packet as it reads it (sing-box quic-go `v0.61.0-sing-box-mod.12` `sys_conn.go:154`,
  `:194`, `sys_conn_oob.go:406`); a batch here comes from one `recvmmsg` or `WSARecvMsg` call, so stamping per
  batch is the same up to the call's own duration. Contract: `crates/proxy/tests/quinn_recv_time.rs`.
- `src/runtime/tokio.rs`: on Linux and Android, the first `wrap_udp_socket` opens one loopback UDP socket, connected
  to itself so nothing else reaches it, runs `UdpSocketState::new` on it and keeps it for the process. quinn-udp turns
  on UDP_GRO for every socket, and the kernel counts each such socket in the UDP encapsulation static keys
  (`udp_tunnel_encap_enable`; `udpv6_destroy_sock` releases them); a count moving between zero and one patches kernel
  text (`jump_label_update`) and synchronises every CPU. A client that opens a socket per QUIC connection, as XHTTP
  over HTTP/3 and the QUIC proxies do, paid that on open and close of every connection when no other GRO socket was
  open: 11.4% of the core's CPU samples in stream-one CRR on Linux arm64 (`clqrb_crr_profile_1`), with the IPIs
  landing on the peer's and origin's CPUs too. quic-go never sets UDP_GRO (metacubex quic-go
  `v0.61.1-0.20260727080200-2548683b76f4` `sys_conn_oob.go:80-143`), so its clients never touch the keys. While one
  GRO socket is open the count stays above zero and the per-connection change is an atomic increment. The keys gate
  a per-packet encapsulation check that any open QUIC socket already enables. Contract:
  `crates/proxy/tests/quinn_gro_key.rs`.
- `src/connection.rs`: when a connection's driver ends, however it ends, its state puts a socket that never
  sends or receives in place of the endpoint's. Upstream keeps the socket and its poller in the connection state
  until the last `Connection`, stream or datagram handle goes, and a server hands such handles to work that outlives
  the connection: a UDP session's reply sits in the tunnel's NAT for its idle time, and a TCP relay the client half
  closed runs until the destination closes. Until then a listener stopped by a reload could not free its port for
  the listener built in its place. The endpoint itself is released by `crates/quic/src/release.rs`; its contract
  `a_drained_connection_kept_by_a_handle_frees_the_port` holds a server handle past the drain.
- `src/send_stream.rs`, `src/connection.rs`: `SendStream::poll_acked` completes once every byte written is
  acknowledged, with the peer's code if it stopped the stream first; a reset or forgotten stream has nothing to wait
  for, while a finished one waits for its FIN to be acknowledged too. It registers a waker in `State::acked`, woken
  by `StreamEvent::Acked`, by the stream's `Stopped` event, by a rejected 0-RTT and by the connection's end, and
  removed when the stream drops. The other quinn users (Hysteria 2, TUIC, MASQUE, xhttp over HTTP/3, the QUIC
  listeners) never call it, so their streams take the old path: no event, no waker, no allocation. `naive::h3_tests`
  checks the stop and close wake-ups. The NaiveProxy outbound uses it to cancel a tunnel as Chromium does, with
  RESET_STREAM, without abandoning bytes in flight. Withdraw with the h3, h3-quinn and quinn-proto changes.
- `src/recv_stream.rs`: `RecvStream::poll_read_chunk` is public, unchanged otherwise; the vendored h3-quinn reads
  through it so its `RecvStream` never gives up the stream while a read waits.
- `src/incoming.rs`: read-only `Incoming::initial_src_cid` accessor.

The `src/incoming.rs` accessor forwards `proto::Incoming::initial_src_cid` next to upstream `Incoming::orig_dst_cid`
(`quinn/src/incoming.rs:98-100`). ShadowQUIC uses it to claim only the authenticating capture the client's own Initial
started, without altering QUIC endpoint behavior.
- `Cargo.toml`, `benches/`, `examples/`, `tests/`: the `[[example]]`, `[[test]]` and `[[bench]]` targets are removed
  with their sources.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

`quinn-udp` is not vendored; an upgrade moves all three crates together.

## quinn-proto 0.11.19

The package archive checksum is `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`, as the
original Cargo.lock recorded it.

- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

- `src/congestion.rs`: optional `send_quantum` and `on_packet_lost` follow the API proposed in
  [quinn#2481](https://github.com/quinn-rs/quinn/pull/2481) (head `01b8848d`) and merged in
  [noq#611](https://github.com/n0-computer/noq/pull/611) (`0ac6b462`). An additional optional
  `min_pacing_delay` preserves fixed-rate controllers' timer granularity. `pacing_rate` keeps Quinn's bits/s
  units; supplying a send quantum opts in, so existing diagnostic rates do not activate pacing.
- `src/connection/pacing.rs`, `src/connection/mod.rs`, `src/connection/packet_builder.rs`: an opted-in controller
  supplies the rate and burst separately from its window. Other controllers retain the original pacer. The
  rate budget charges actual packet lengths, including ACK-only packets, while the native budget still charges
  congestion-controlled bytes. Pacing inputs are sampled once per outgoing batch before ACK-only sends can
  bypass admission; the per-datagram congestion window remains current. Loss callbacks count ack-eliciting packets,
  excluding ECN and MTU probes.
- `src/connection/pacing.rs`, `src/connection/mod.rs`: on an explicit-rate deficit, schedule a refill using Quinn's
  existing 2ms burst interval, leaving the controller's minimum-delay worth of headroom for timer overshoot and
  reserving exact pending packet bytes. Existing credit still admits immediately; native pacing is unchanged.
- `src/congestion/cubic.rs`, `src/congestion/new_reno.rs`: default the optional pacing inputs to unset.
- Pacer unit tests run through `crates/proxy/tests/quinn_pacing.rs`, which includes the vendored source so the
  workspace gate executes the tests without a separate target or dependency graph. Late-wake tests check H2/SQ's
  rate headroom and H1's unchanged reference minimum-wait deadline, including its packet-remainder clipping.
- Admission and refill subtract the exact buffered packet reservation before applying the quantum bound;
  a one-MTU quantum test checks that the buffered packet cannot lend that credit to the next packet.
- A repeated budget-query regression test checks that unsent fractional credit is not lost between polls.
  Explicit pacing caches its current rate and computes budget from the last actual send, as the reference
  pacer's `Budget`/`SentPacket` pair does; polling cannot consume fractional elapsed credit. Native accounting
  and refill arithmetic remain unchanged.
  Explicit credit and its minimum-delay floor share one last-send timestamp, avoiding duplicate connection state.
  The H1 deadline comparison maintains an independent reference budget and last-send time.
- A buffered-packet regression test covers the minimum-delay anchor at cold start and on an early H1 poll.
  A reserved packet is finalized at the current transmit time before the connection returns, so it also
  anchors the next scheduled minimum delay. No timer value, capacity or native arithmetic changes.

- `src/connection/mod.rs`, `src/connection/spaces.rs`, `src/connection/streams/state.rs`: when a PTO has no new
  STREAM data, queue the oldest packet's still-unacknowledged STREAM ranges through the existing stream retransmit
  scheduler. Original STREAM/FIN metadata remains available for ACKs; PTO does not report congestion loss. New
  stream data and the existing control-only recovery path retain priority and behaviour.
- `src/connection/send_buffer.rs`, `src/connection/streams/send.rs`: an ACK withdraws queued copies of its bytes/FIN;
  later retransmit requests clip the discarded prefix and exclude selectively ACKed ranges. Empty/reset/closed
  scheduler entries cannot resurrect data or FIN after an original or probe copy was acknowledged.
- Recovery contracts in `crates/proxy/tests/quinn_pto.rs` run real QUIC endpoints on a virtual link, including
  delivery before any new ACK, both ACK orders, pending-probe cancellation, repeated probes, FIN/reset, exhausted
  flow credit, new-data priority and control-only probes.
- `src/connection/streams/mod.rs`, `src/connection/streams/send.rs`, `src/connection/streams/state.rs`:
  `SendStream::wait_acked` reports whether every byte written so far, retransmissions included, is acknowledged
  (`SendBuffer::is_fully_acked`), or the stream is reset, stopped or forgotten; otherwise it marks the stream, and
  the acknowledgement that leaves none of its bytes unacknowledged raises `StreamEvent::Acked` once and clears the
  mark. A stream never marked keeps the old path: one `bool` per stream and no event.
  Contracts in `crates/proxy/tests/quinn_pto.rs`: not acknowledged before the ACK, acknowledged after it, after a
  lost packet's retransmission, no event for a stream nobody waits on, nothing to wait for after a reset. Withdraw
  with the quinn change.
- `src/connection/mod.rs`: a 1-RTT packet that carries DATAGRAM frames and nothing else no longer bundles a pending
  ACK at the end of `populate_packet`; it carries one only when an ACK is already due (`PendingAcks::can_send`, the
  ACK branch at the top of the packet), and otherwise the `MaxAckDelay` timer sends it alone. A datagram exchange
  then acknowledges every second ack-eliciting packet instead of every one. This is the default path of sing-box's
  quic-go `v0.61.0-sing-box-mod.12` (`reference-choices.md`, Reference by area): `packet_packer.go:724-729` asks
  for an ACK only if queued unless the packet has stream data, control frames or retransmissions; `framer.go:62-71`
  counts stream data, control frames and PATH_RESPONSE, not DATAGRAM; `received_packet_tracker.go:79`, `:187` and
  `:209-213` queue an ACK every second ack-eliciting packet or when the ACK alarm fires. Quinn's own immediate
  threshold is the same two packets (`spaces.rs` `ack_eliciting_threshold` 1). Only a packet whose payload is
  wholly DATAGRAM frames changes: PING, IMMEDIATE_ACK, PATH_CHALLENGE, PATH_RESPONSE, NEW_TOKEN, STREAM and every
  retransmitted frame keep the bundling, as quic-go's control frames and path responses do. Quinn bundled an ACK
  into the next packet after every ack-eliciting one, so a request-response over datagrams gave the peer one ACK
  per small packet; on the Windows VM mihomo's BBR server then sampled about 75 KB/s and paced `udp-rr` replies at
  1.5 ms after a bulk transfer (`clw_rrack_2`, Go 0.21 ms). Contracts in `crates/proxy/tests/quinn_pto.rs`: every
  second datagram reply carries the ACK, a lone one waits for the ACK delay, and a STREAM reply still carries it.
- `src/congestion.rs`, `src/connection/paths.rs`, `src/connection/mod.rs`: `ControllerFactory` gains a default method
  `build_migrated` (defaulting to `build`) and `Connection::migrate` constructs non-NAT-rebind paths through
  `PathData::migrated` instead of `PathData::new`, while `PathData::reset` (`Connection::path_changed`) continues to
  call `build`. Stock controllers keep RFC 9000 §9.4 reset. `concord_quic::SwitchFactory` uses its configured
  initial controller for `build` and carries live Brutal/BBR state across `build_migrated`, resetting Brutal's
  cached RTT to 100 ms. Concord does not call `Connection::path_changed`. Migration contracts in
  `crates/quic/src/congestion.rs` and
  `crates/proxy/src/server/hysteria2/tests.rs`.
- `src/connection/streams/recv.rs`: backports quinn-rs/quinn `abd6dc645d` and unifies STREAM FIN and RESET_STREAM
  final-size validation in `Recv::validate_final_offset` (RFC 9000 §4.5, §20.1), rejecting an initial FIN shorter than
  already-received bytes with `FINAL_SIZE_ERROR` instead of wedging reads in `Blocked`. Contract in
  `crates/quic/tests/quinn_rfc.rs`.
- `src/transport_parameters.rs`: backports quinn-rs/quinn `48854d4863` (accepting non-minimal varint encodings of
  numeric transport parameters while `remaining_before - r.remaining() != len` still checks exact consumption,
  RFC 9000 §16) and `fbc8fa252a` (rejecting duplicate `grease_quic_bit` and `min_ack_delay`), and additionally tracks
  ignored/unknown transport parameter IDs to reject duplicates (RFC 9000 §7.4). Contract in
  `crates/quic/tests/quinn_rfc.rs`.
- `src/frame.rs`, `src/connection/mod.rs`: backports quinn-rs/quinn `e7779a461b` (`Frame::allow_in_0rtt`) so 0-RTT
  packets allow application `CONNECTION_CLOSE` (0x1d) and reject frames forbidden in 0-RTT: frames disallowed by
  RFC 9000 §12.4 Table 3 (`ACK`/`ACK_ECN`, `CRYPTO`, `NEW_TOKEN`, `PATH_RESPONSE`, `HANDSHAKE_DONE`),
  `RETIRE_CONNECTION_ID` disallowed by RFC 9000 §12.5, and `ACK_FREQUENCY`/`IMMEDIATE_ACK` (whose `min_ack_delay`
  cannot be remembered across connections). Contract in `crates/quic/tests/quinn_rfc.rs`.
- `src/connection/mod.rs`, `src/connection/paths.rs`: `Frame::PathResponse` validates `self.path` whenever the token
  matches `self.path.challenge`, without requiring `remote == self.path.remote`, and `PathData::cancel_challenge`
  unifies clearing `challenge` and `challenge_pending` across timeout, current-path validation, and superseded
  `prev_path` challenges (RFC 9000 §8.2.3). Contract in `crates/quic/tests/quinn_rfc.rs`.
- `src/connection/cid_state.rs`, `src/connection/mod.rs`: `CidState` stores active local `(sequence -> ConnectionId)`
  entries; `on_cid_retirement` rejects unissued sequences `sequence >= self.issued` (fixing the off-by-one `>` check)
  and rejects retiring the carrying packet's destination CID (RFC 9000 §19.16), while remaining idempotent on legal
  duplicate retirements. Contract in `crates/quic/tests/quinn_rfc.rs`.
- `src/connection/mod.rs`: `discard_space` clears `space.loss_probes` and resets `self.pto_count = 0` before re-arming
  the loss detection timer (RFC 9002 §6.2.2, Appendix A.11), so discarding Initial keys does not carry Initial PTO
  backoff into Handshake. Contract in `crates/quic/tests/quinn_rfc.rs`.
- `src/endpoint.rs`: read-only `Incoming::initial_src_cid` accessor.

The `src/endpoint.rs` accessor returns `&self.packet.header.src_cid` next to upstream `Incoming::orig_dst_cid`
(`quinn-proto/src/endpoint.rs:1224-1228`), exposing the client Initial SCID Quinn already records with zero endpoint
behavior change. ShadowQUIC uses it when claiming an authenticating capture.
- `src/packet.rs`, `src/frame.rs`: `PartialDecode::new` and `ProtectedHeader::decode` check 62-bit long-header payload
  length and Initial token length in `u64` before narrowing to `usize` (RFC 9000 §16, §17.2.2–17.2.4), and
  `scan_ack_blocks` takes `n: u64` instead of narrowing `extra_blocks` to `usize` (RFC 9000 §16, §19.3), avoiding
  32-bit truncation of 62-bit wire values. Contracts in `crates/quic/tests/quinn_rfc.rs`.
- `src/congestion.rs`, `src/connection/mod.rs`, `src/connection/packet_builder.rs`, `src/connection/paths.rs`, `src/congestion/bbr/mod.rs`, `src/congestion/bbr/rtt.rs`, `src/congestion/cubic.rs`, `src/congestion/new_reno.rs`, `src/packet.rs`:
  deliver per-packet send notifications (`Controller::on_packet_sent`) from `PacketBuilder::finish_and_track`
  for every tracked packet, ordinary and standalone (including short GSO segments and MTU probes), passing
  pre-packet ACK-eliciting flight (`in_flight.ack_eliciting == 0`). `BbrReference` selects the protocol's
  quiescence and application-limited rules: Hysteria2 (`BbrReference::SingQuic`) marks an idle sender before
  `on_packet_sent` using the pacing quantum plus timer granularity (sing-box quic-go
  `internal/ackhandler/sent_packet_handler.go:142,362-376,1343-1356`) and latches quiescence exit on an
  application-limited packet sent into an empty flight (sing-quic `congestion_meta2/bbr_sender.go:443-449,811-812`).
  TUIC and ShadowQUIC (`BbrReference::Mihomo`) latch quiescence exit when a packet leaves the ACK-eliciting
  flight empty (mihomo `transport/tuic/congestion_v2/bbr_sender.go:420-429`) and mark application-limited at
  `on_end_acks` entry when `prior_in_flight < target(1.0)` (mihomo `bbr_sender.go:516-545,782-786`).
  `BbrRtt` keeps the model's positive min RTT, quiescence latch and typed per-space application-limited boundary
  (cloned or reset with the controller, cleared when an admitted delivery record reaches the boundary). The
  minimum expires after 10 s independently of application limitation (mihomo
  `transport/tuic/congestion_v2/bbr_sender.go:51`). ProbeRTT marks application-limited and holds its 200 ms
  minimum (mihomo `bbr_sender.go:53`, basis B), refreshing the minimum's timestamp on exit.
  The ACK entry distinguishes peer ACKs from Retry (`AckedSendTime::Inferred`), whose implied confirmation
  supplies no BBR delivery or RTT sample while Cubic and Reno still receive the inferred send time.
  Contracts are in `crates/quic/tests/{quinn_bbr,bbr_startup}.rs`.
- `src/congestion/bbr/mod.rs`: stock BBR's Startup window follows mihomo `3c0d10a5`
  `transport/tuic/congestion_v2/bbr_sender.go:656-667,922-951` and sing-quic `7e0a5869a5f4`
  `congestion_meta2/bbr_sender.go:661-672,920-949`. It grows only while below its target or before the initial
  window is acknowledged; upstream compared the 2.885 gain with the byte target, which always held. Without a
  bandwidth sample the target is the gain times the initial window. The default tuning adds no ACK-aggregation
  excess to the Startup target, which the `standard` profile of both references leaves off
  (`enableAckAggregationStartup`) and which grew by every acknowledged byte while no sample existed. `window()` caps
  what it returns at 20000 packets of the current
  MTU (basis B, quic-go's `MaxCongestionWindowPackets`, `transport/tuic/congestion/cubic_sender.go:18`), so ProbeRTT,
  a lowered MTU and a large configured initial window stay within it; the ProbeRTT exit threshold reads the same
  window. An ACK also drops the excess from the stored window, as both references do (`bbr_sender.go:951` and
  `:949`), so a later larger MTU does not release it. `bytes_per_second` in `sampler.rs` divides in `u128` and
  saturates only the quotient, so a pacing rate derived from an initial window above about 18 GB neither overflows
  nor comes out orders of magnitude low; the published bit rate saturates and the burst is derived from it. Contracts are the BBR unit
  tests that `crates/quic/tests/quinn_bbr.rs` compiles.
- `src/congestion.rs`, `src/congestion/bbr/mod.rs`: `BbrConfig::tuning` takes a `BbrTuning` (the Startup pacing and
  window gains, the ProbeBW window gain, the flat rounds that end Startup, drain-to-target and the Startup
  ACK-aggregation term), so one state machine serves every BBR profile. Its default matches mihomo `3c0d10a5`
  (`transport/tuic/congestion_v2/bbr_sender.go:139-147`) and sing-quic `7e0a5869a5f4`
  (`congestion_meta2/bbr_sender.go:123-131`) for `standard`: 2.0 Startup/Drain window gain (`K_DERIVED_HIGH_CWNDGAIN`),
  `drain_to_target` off, and `startup_ack_aggregation` off. The bandwidth-delay and expected-acknowledgement products
  saturate. The ProbeBW gain cycle and the 1.25 Startup growth target are mihomo's
  (`congestion_v2/bbr_sender.go:42,57`, basis B). Contracts are the BBR unit tests that
  `crates/quic/tests/quinn_bbr.rs` compiles.
- `src/congestion.rs`, `src/congestion/bbr/mod.rs`, `src/congestion/bbr/rtt.rs`, `src/congestion/bbr/sampler.rs`, `src/congestion/bbr/bw_estimation.rs`, `src/congestion/cubic.rs`, `src/congestion/new_reno.rs`, `src/connection/mod.rs`, `src/connection/packet_builder.rs`, `src/connection/paths.rs`, `src/connection/spaces.rs`:
  stock BBR samples the delivery rate per packet in `sampler.rs`, as mihomo `3c0d10a5`
  `transport/tuic/congestion_v2/bandwidth_sampler.go` and sing-quic `7e0a5869a5f4`
  `congestion_meta2/bandwidth_sampler.go` do, replacing upstream's removed `bw_estimation.rs`, whose sample was one
  packet over the gap between two ACK-processing times and whose maximum never expired. The connection calls
  `Controller::on_packet_sent` once per tracked packet from `finish_and_track`; for an ACK-eliciting packet BBR
  returns a `DeliveryRecord` snapshot, which `SentPacket` keeps boxed (raising `size_of::<SentPacket>()` from 96 to
  104 bytes, within the 128-byte limit) and hands back through `AckedSendTime::Acked` and `on_packet_lost`. A record
  counts only for the controller instance that sent it (by per-space first-sent packet number), on the current path
  (by path generation). Each ACK event settles once in `on_end_acks`, which now runs after the path RTT update so
  initial pacing reads the freshly updated `RttEstimator::measured_min()`; an event with neither delivery nor loss of
  the controller's own packets changes nothing. BBR publishes an explicit pacing rate from its first packet, with a
  65,536 B/s floor, 1 ms minimum pacing delay, 100 ms unmeasured-RTT fallback, and a unified 4 ms burst of that rate
  (at least 10 packets, matching mihomo `bbr_sender.go:26,606-653`, `pacer.go:12,53-58`; the runtime-bound difference
  from sing-quic's 2 ms burst is recorded in `.agents/reference-choices/deliberate/quic.md`). Contracts are in
  `crates/quic/tests/{quinn_bbr,bbr_startup}.rs`.
- `src/congestion/bbr/min_max.rs`: the three-choice max filter follows mihomo `3c0d10a5`
  `congestion_v2/windowed_filter.go:102-149` and sing-quic `7e0a5869a5f4` `congestion_meta2/windowed_filter.go:104-151`:
  a choice counts as a copy of the one above it when their values match and ages from its own round. Upstream compared
  their rounds and aged both from the best one, so a steadily falling series kept a higher maximum. The filter serves
  the bandwidth estimate and the ACK-aggregation height. The contract is the unit test that
  `crates/quic/tests/quinn_bbr.rs` compiles.
- `src/config/mod.rs`, `src/config/transport.rs`, `src/transport_parameters.rs`, `src/frame.rs`, `src/connection/mod.rs`, `src/connection/datagrams.rs`, `src/connection/stats.rs`: `TransportConfig` gains
  `max_datagram_frame_size(VarInt)` (defaulting to upstream's `datagram_receive_buffer_size.min(u16::MAX)` derivation
  when unset) and exposes a single `datagram_receive_config() -> Option<DatagramReceiveConfig>` pairing the receive
  window with the advertised/enforced frame limit clamped to what the window can hold
  (`window - size_of::<Datagram>() + 1`, or `0` when `window < size_of::<Datagram>()`), so no frame legal under the
  handshake advertisement can trigger receive-buffer `PROTOCOL_VIOLATION` (RFC 9221 §3, §5.3).
  `TransportParameters::new` advertises that limit, `frame::Iter::try_next` records exact wire frame length (type +
  optional varint length + payload), and `DatagramState::received` rejects frames exceeding it with
  `TransportError::PROTOCOL_VIOLATION` before receive-buffer accounting or eviction (including rejecting any DATAGRAM
  frame when `max_datagram_frame_size` is `0`). On the send path (`Datagrams::max_size`), because Quinn always writes
  length-prefixed `0x31` frames (at least 2 bytes), peer `max_datagram_frame_size < 2` returns `None`
  (`SendDatagramError::UnsupportedByPeer`) instead of `Some(0)` emitting an illegal 2-byte empty frame. Replaces
  Concord's TLS transport-parameter rewriter `CappedFrame`. Contracts in `crates/quic/tests/quinn_rfc.rs`.

- `src/connection/mod.rs`, `src/connection/paths.rs`, `src/endpoint.rs`: anti-amplification credit goes only to the
  path a datagram came from, once, for the whole datagram, after processing it, so the datagram that migrates the
  connection counts on its new path (RFC 9000 §8.1, §9.3.1); the first datagram is measured by the endpoint before
  decryption shortens it. A PATH_RESPONSE for another address is sent ahead of, and not bound by, the current path's
  anti-amplification, congestion and pacing limits, and an on-path response queued after it does not hold it back. It
  is not tracked, as the off-path PATH_CHALLENGE is not, so it stays out of that path's congestion, pacing and loss
  state. An unvalidated destination gets at most three times the bytes of its datagrams, less what earlier responses
  took (RFC 9000 §8.2.2); the response queue keeps that count per address from its first datagram and drops a response it cannot pay for.
  It holds sixteen addresses, and an address with no response waiting gives up its place to a new one.
- `src/connection/mod.rs`, `src/connection/spaces.rs`: each packet number space keeps two largest acknowledged
  numbers. The one the ACK names orders ECN feedback, with counts or without them (RFC 9000 §13.4.2.1), and bounds the
  encoding of sent packet numbers, as upstream does. RTT, loss and congestion reason from the largest acknowledged
  packet that has a record, with its send time, and the RTT is sampled only when that is the one the ACK names: an
  off-path probe has no record (§9.4). The sample and the first-sample boundary go to the path that packet was sent on,
  and to none once that path is released; `Connection::path_of` is the one place a sent packet is matched to its path.
- `src/connection/mod.rs`, `src/connection/spaces.rs`: no Application Data PTO until the handshake is confirmed
  (RFC 9002 §6.2.1). A client confirms it on HANDSHAKE_DONE or on an ACK of a packet it sent with 1-RTT keys
  (RFC 9001 §4.1.2), told from the 0-RTT ones by the first 1-RTT packet number.
- `src/connection/assembler.rs`: the bound on unique buffered bytes takes its minimum in `u64`; narrowing the span
  first truncates it on 32-bit targets.
- `src/tests/mod.rs`: the exact anti-amplification credit of a first and of a migrating coalesced datagram.
- `src/crypto/rustls.rs`: `QuicClientConfig::on_handshake_error` calls a hook with the `rustls::Error` that fails a
  client session's `read_hs`. The `TransportError` built from it keeps only the error's text, and an ECH rejection
  carries the server's `retry_configs` in the error. A config without a hook, and every server session, is unchanged.

Upstream comparison: [quinn main `765abecf`](https://github.com/quinn-rs/quinn/blob/765abecf7b5e18e5eeb8aa46e30e2174c54547d7/quinn-proto/src/connection/spaces.rs)
still queues only control retransmits in `maybe_queue_probe`, with no equivalent STREAM requeue or ACK-copy
bookkeeping. The independent upstream DATAGRAM-ready guard is outside this patch.

Upgrade `quinn`, `quinn-proto` and `quinn-udp` together; replay these changes and the quinn changes above.

Known failures of the crate's own tests, which `cargo xtask test-vendor` runs and skips by name (the quinn-proto
suite's `skips` in `xtask/src/test_vendor.rs`, to be changed with these): `tests::ack_bundled_with_datagrams`
expects an ACK in every datagram-only packet, the bundling the DATAGRAM ACK change above (`5694ec6e`) removes on
purpose; `tests::blackhole_after_mtu_change_repairs_itself` expects at least three lost packets, and most likely the
PTO requeue above (`b8b24977`), which does not report probes as congestion loss, lowers the count (inferred, not
checked by withdrawing that change alone); `tests::datagram_recv_buffer_overflow` expects the whole receive window as the
peer's datagram limit, which the DATAGRAM limit change above clamps to what the window can hold.

## rustls 0.23.46

The package archive checksum is `48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf`.

- `src/conn.rs`, `src/client/client_conn.rs`, `src/common_state.rs`: a checked buffered-client handoff to the
  existing kernel connection export. It refuses retained ciphertext/plaintext, partial handshake messages, pending
  output, a queued KeyUpdate answer or a pending key refresh, errors and close state; successful export keeps
  traffic sequences and the KeyUpdate schedule. The caller can check eligibility without consuming the connection
  and retain upstream I/O when it is not quiescent.
- `src/verify.rs`, `src/client/tls13.rs`: a client whose ECH offer was rejected verifies the server through
  `ServerCertVerifier::verify_ech_rejection`, which by default calls `verify_server_cert`. rustls already passes the
  public name there, but a verifier cannot tell that call from an ordinary one, and only this one decides whether the
  server's `retry_configs` reach the caller.
- `Cargo.toml`, `src/lib.rs`, `src/server/builder.rs`, `src/server/server_conn.rs`, `src/server/tls13.rs`: behind the
  `concord-test-ech-retry` feature, off by default and enabled only by a dev-dependency, `ServerConfig` takes an
  `EchRetryConfigs` that is told the `config_id` of each client's outer ECH extension and may answer with the
  `retry_configs` for that handshake's `EncryptedExtensions`. rustls servers cannot decrypt ECH, so every offer stays
  rejected; this is what lets a QUIC test server reject one the way a server with rotated keys does.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

## shadowsocks 1.25.0

The package archive checksum is `e2065b026dbe4f47048eca384adf07f693bf901050d80abd3adb7b2422709b2d`.

- `src/relay/tcprelay/crypto_io.rs`, `proxy_stream/client.rs`, `proxy_stream/mod.rs`: split cipher and client
  streams over independently owned transport halves. The reader preserves response authentication and the sent
  request nonce; the writer retains its handshake and cipher state. Mutable transport access lets ciphertext
  already accepted from a caller-owned buffer drain before a subsequent encrypted write after splitting.
- `src/relay/tcprelay/aead.rs`, `src/relay/tcprelay/aead_2022.rs`, `src/relay/tcprelay/crypto_io.rs`, `proxy_stream/client.rs`:
  an opt-in owned write.
  Once a writer's startup bytes have drained (the classic AEAD salt and address; the AEAD-2022 authenticated header
  and EIH), `EncryptedWriter::encrypt_in_place` seals one normal record in caller-owned length/payload/tag space.
  `crypto_io::seal_owned_record` frames the record for both families; each writer passes its own payload limit
  (`0x3FFF`, `0xFFFF`) and its cipher, which advances the record nonces. `CryptoStream` dispatches the hook to the
  active writer. Pending ciphertext remains the caller's responsibility; stream ciphers, request construction,
  padding and all readers keep their original paths.
- `src/relay/udprelay/aead_2022.rs`: write zeroes into the client and server padding before encryption.
- `src/relay/mod.rs`: an AEAD-2022 request header whose payload is under 900 bytes gets 1 to 900 bytes of padding, as
  sing-shadowsocks sends; upstream padded only an empty payload, by 0 to 900 (`f53191e`).
- `src/relay/tcprelay/proxy_stream/client.rs`:
  - the padding is zeroed instead of left as uninitialized memory (`f53191e`);
  - the first write, which carries the address, goes out over as many `poll_write_encrypted` calls as it needs, since
    each seals at most one chunk (`8f40a78`);
  - `ProxyClientStream::from_stream_with_key` takes the method, the key and the identity keys in place of a
    `ServerConfig`, and `from_stream` calls it with that config's three. To replay on a new release: move the body of
    `from_stream` into the new function, read the method from its argument (the stream's cipher and the AEAD-2022
    `CheckRequestNonce` state both take it), and import `bytes::Bytes`. Anything else `from_stream` has come to read
    from the config becomes a further argument.
- `src/relay/tcprelay/aead_2022.rs`, `src/relay/tcprelay/mod.rs`, `Cargo.toml`: `set_clock` replaces the system
  clock for AEAD-2022 TCP timestamps; `concord-proxy` points it at the engine's NTP-corrected clock (`f53191e`). The
  clock sits in an `ArcSwapOption`, read without a lock, so `Cargo.toml` makes `arc-swap` a plain dependency instead
  of one `hickory-dns` turns on. The UDP relay keeps upstream's system clock: Concord's SS UDP runs its own codec
  (`crates/proxy/src/ss/udp`), and the vendored UDP relay serves only as the reference wire format in tests.
  That relay is upstream's code, but it calls the padding helper in `src/relay/mod.rs` changed above, so a packet whose
  payload is under 900 bytes carries 1 to 900 bytes of padding and may differ in length from original 1.25.0's.
- `Cargo.toml`, `tests/`: the `[[test]]` targets, their sources and the `env_logger` dev-dependency are removed.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

## tokio 1.54.1

The package archive checksum is `b52fd3255258d26fac7264ab5a76b53c13367136dc011d3d6ad4f8ed070396a3`.

- `src/runtime/scheduler/multi_thread/worker.rs`, `src/runtime/scheduler/multi_thread/idle.rs`:
  - Fix self-notification on driver wake: move `should_notify_others` -> `notify_parked_local` out of `park_internal`
    into `Context::park` after `transition_from_parked` (and into `Context::park_yield`). Previously, a worker waking
    from the I/O or timer driver with >=2 tasks was still in `idle.sleepers`, so `worker_to_notify` could pop and
    unpark the waking worker itself, leaving its parker `NOTIFIED` (forcing a noop park on the next turn) and causing
    `unpark_worker_by_id` to fail and mis-set `is_searching = true`.
  - Fix spurious wakeup on empty queues: `Handle::transition_worker_from_searching` now calls `notify_if_work_pending`
    (returning `bool`, reusing the same `SeqCst` RMW Dekker ordering as `transition_to_parked`) instead of
    unconditionally calling `notify_parked_local` when no stealable or injected tasks exist. `TimerFlavor::Alternative`
    retains the unconditional notify because `notify_if_work_pending` does not inspect `inject_timers`.
  - Fix spurious wakeup on single-task `yield_now`: `Handle::schedule_local` splits `is_yield` from
    `!core.lifo_enabled` and checks `core.should_notify_others()` (`!is_searching && lifo_slot.is_some() +
    run_queue.len() > 1`) instead of unconditionally waking a parked worker when the yielded task is the only
    runnable task on the worker. `Schedule::yield_now` is only called from `Harness::poll` after `poll_future`
    has already returned `Pending`, so the current worker immediately returns to `Context::run` to poll the
    task; waking a `PARKED_DRIVER` peer for a lone yielded task produced ~24 `eventfd` writes/MB on Linux TUN
    UDP. Unlike earlier reverted TUN workarounds—arming the queue `AsyncFd` wait at park (`6997a798`, which
    added `epoll_ctl` churn and park waits) and suppressing local driver wakes in `TxPool` (`6f4210f8`, which
    regressed Shadowsocks download and multi-flow throughput)—this fixes the scheduler wakeup directly with no
    extra `epoll_ctl` and still wakes a peer worker whenever >=2 local tasks are runnable.
  - Unit tests (`concord_tests` in `worker.rs`, with `Idle::is_searching_any` test helper in `idle.rs`, plus workspace
    stable-API regressions in `crates/platform/tests/tokio_scheduler.rs`) reproduce all three bugs before the fixes
    and assert zero self-notify noop parks, zero mis-set `is_searching`, single-worker wakeup on single remote task
    spawns and single-task self-yields, two-task LIFO+yield peer wakeups, and bounded I/O latency on a parked
    driver worker while a peer self-yields.
    Tokio's upstream `rt_metrics`, `rt_threaded`, `rt_unstable_metrics`, and `rt_unstable_eager_driver_handoff` suites
    were also verified against the full upstream package before trimming `tests/`.
- `src/runtime/driver.rs`, `src/runtime/mod.rs`, `src/runtime/time/entry.rs`, `src/runtime/time/mod.rs`, `src/runtime/time/source.rs`, `src/runtime/time/tests/mod.rs`, `src/runtime/time/wheel/level.rs`, `src/runtime/time/wheel/mod.rs`, `src/time/sleep.rs`, `src/util/linked_list.rs`:
  - Fire traditional wheel timers at their nanosecond deadline instead of rounding each deadline up to the next
    millisecond (`TimeSource::deadline_to_tick` added 999,999 ns and parked for whole milliseconds, adding ~1 ms of
    overshoot to every sleep). `TimerShared.state` now stores the deadline in nanoseconds while `registered_when`
    keeps the 1 ms wheel slot (`floor(deadline)`). Entries whose millisecond slot has been processed while their
    nanosecond deadline lies later in that millisecond wait on a per-wheel `held` list (marked by `REGISTERED_HELD`
    in `registered_when` for cancellation), because 1.54's `next_occupied_slot` skips the slot holding `elapsed`.
    `Wheel::next_wake_nanos` scans the `held` list and the next level-0 slot for the earliest nanosecond deadline
    so `Driver::park_internal` parks for the exact remaining duration. `Timer::new`/`init`/`reset` take `Instant`
    directly (`TimerFlavor::Alternative` keeps millisecond ticks). A timer fires only when `deadline <= clock.now()`,
    verified by `runtime::time::tests::concord_tests`, the upstream tokio 1.54.1 `time_*` and `rt_time_start_paused`
    suites, and `crates/platform/tests/timer_deadline.rs`.
- `src/net/tcp/socket.rs`, `src/net/tcp/stream.rs`: on Windows, `TcpSocket::connect` (and `TcpStream::connect`,
  which delegates to it) registers a `mio::ConnectEx` as an ordinary I/O source, waits for its writable event unless
  `ConnectEx` already succeeded, and wraps the connected socket in a new `TcpStream` that is assumed writable. Cancellation drops the source, which
  closes the socket; runtime shutdown and admission after it are the driver's usual ones. A socket `ConnectEx` cannot
  use takes upstream's `connect()` path. Upstream `tokio` 1.54.1 uses non-blocking `connect()` on Windows; this
  follows Go 1.27.3 `net/fd_windows.go:122-185`. Contracts: `crates/platform/tests/windows_connect_ex.rs`.
- `src/net/windows/handle_wait.rs`, `mod.rs`: `tokio::net::windows::handle_wait::HandleWait` registers a
  `mio::windows::HandleWait` with the current runtime's I/O driver. `arm` forwards to it; `poll_signaled` is ready
  once for the signals delivered since it was last ready, clearing the readiness as it returns. The registration
  belongs to the runtime that made it: after that runtime shuts down `poll_signaled` returns an error, and dropping
  the value, on any thread or inside another runtime, cancels the association. Contracts:
  `crates/platform/tests/handle_wait.rs`.
- `Cargo.toml`, `tests/`: the `[[test]]` targets are removed with their sources.
- `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml.orig`: crates.io packaging metadata, omitted.

A tokio security release is taken in these steps:

1. Download the release's `.crate`, compare its SHA-256 with the `cksum` of its line in the crates.io index, and
   unpack it twice beside the pinned 1.54.1 package: one copy for reference, and one working copy that keeps the
   release's `tests/` and `[[test]]` targets.
2. Replay Concord's changes into the working copy, only in the `src/` files the bullets above list:
   `git merge-file <working>/<file> <1.54.1>/<file> vendor/tokio/<file>` brings in Concord's change and leaves
   conflict markers where upstream changed the same lines. `Cargo.toml` is not merged here, since Concord's change
   to it removes the `[[test]]` targets the next step runs; step 4 redoes it.
3. In the working copy, run the release's `rt_metrics`, `rt_threaded`, `rt_unstable_metrics`,
   `rt_unstable_eager_driver_handoff`, `rt_time_start_paused` and `time_*` suites and the library's own tests
   (`--features full,test-util`) twice: once as they are, the configuration Concord ships, and once with
   `RUSTFLAGS="--cfg tokio_unstable"`. Without that flag `rt_unstable_metrics` compiles no tests and passes,
   `rt_unstable_eager_driver_handoff` skips `eager_driver_handoff_fixes_deadlock`, the case that checks the fix,
   and `rt_threaded` leaves out its unstable part.
4. Only then trim: copy the working copy over `vendor/tokio` without `tests/`, `.cargo_vcs_info.json`, `Cargo.lock`,
   `Cargo.toml.orig` or the `target/` the tests built; remove the `[[test]]` targets from its `Cargo.toml`; regenerate
   the `tokio/` lines of `UPSTREAM.sha256` from the release; and update the checksum and version above and the
   workspace `Cargo.toml`.
5. Sync the eight lockfiles that pin the vendored tokio:
   - the root `Cargo.lock`, with `cargo update -p tokio`;
   - `fuzz/Cargo.lock`, with `cargo update -p tokio --manifest-path fuzz/Cargo.toml`;
   - `vendor/test-locks/{tokio,gotatun,h3,quinn-proto}/Cargo.lock`, each regenerated on a copy as
     `.agents/commands.md` describes under `cargo xtask test-vendor` (mio's suite lock pins no tokio);
   - `vendor/h2-tests/Cargo.lock`, with `cargo update -p tokio --manifest-path vendor/h2-tests/Cargo.toml`;
   - `vendor/h2-tests/h2-unit.Cargo.lock`, regenerated on a copy of `vendor/h2` with
     `cargo generate-lockfile --manifest-path <copy>/Cargo.toml --config 'patch.crates-io.tokio.path="vendor/tokio"'
     --config 'patch.crates-io.mio.path="vendor/mio"'`, the two patches `xtask/src/h2_tests.rs` passes.

   `vendor/h3/Cargo.lock` and `vendor/h3-quinn/Cargo.lock` pin tokio 1.28.1, but they are those packages' own
   upstream files, which no build reads, and are left as they are.
6. Run xtask's `vendor_patches` test, `cargo xtask test-vendor tokio gotatun h3 quinn-proto`, `cargo xtask test-h2`,
   `cargo check --locked --manifest-path fuzz/Cargo.toml`, and the Concord tests the Need and proof table lists for
   tokio.

## tun-rs 2.8.16

The package archive checksum is `280a6cc03289f9254d9268eadd5712c476dbd7a47ef51aae86e8b9d0b45dcd43`.

- `Cargo.lock`: registry lockfile omitted; the workspace uses its root lockfile.

- `src/async_device/unix/mod.rs`: `AsyncDevice::into_sync` returns the existing owned device after reactor deregistration, preserving its FD, queued packets and VNET/offload state. TUN queue owners use it with `AsyncDevice::new` to register on their runtime; raw-fd adoption rejects VNET descriptors. It is compiled only on Linux and Android, where `crates/tun` has queue owners; macOS exports its own `AsyncDevice` wrapper instead.
- `src/async_device/macos/mod.rs`, `src/async_device/unix/tokio.rs`: `AsyncDevice::poll_read_with` on macOS calls a caller's read only while the device is readable and clears the readiness on its `WouldBlock`, so `crates/tun` can batch utun reads with `recvmsg_x` without a read of its own to keep Tokio's readiness right. It forwards to the Unix wrapper's method, made visible to the crate; the `Select` model, which keeps no readiness, reads and then waits as its `poll_recv` does.
- `src/async_device/windows/mod.rs`, `src/platform/windows/device.rs`, `src/platform/windows/mod.rs`, `src/platform/windows/tun/mod.rs`: with
  `async_tokio`, a wintun `poll_recv` that finds the ring empty waits for the session's read event through
  `tokio::net::windows::handle_wait::HandleWait`, registered by the first such read, and then reads into the
  caller's buffer on the thread that woke it, with no spin, as sing-tun's Go stack (`95b95fdbf4fc`
  `stack_go_io_windows.go:120-206`; its `Read` spin at `tun_windows.go:437-465` serves the system stack). Upstream
  hands the wait to a `blocking` thread, which reads into a buffer of its own. The wait is armed under the session
  lock, and `disable` signals the read event under the write side of that lock before it ends the session, so a
  pending read ends with the "disabled" error and none can be armed on an ended session. sing-tun's `Close` signals
  it the same way (`tun_windows.go:676-683`); the driver was also seen to signal it as the session ends, which
  wintun's API does not promise. A removed adapter signals the same event and the read returns an error. TAP, `async_io`, `readable()` and a full send ring keep the
  blocking thread; a wintun read whose wait cannot be made returns the error. Contracts:
  `crates/tun/tests/wintun.rs`.
- `src/builder.rs`, `src/platform/windows/device.rs`: `DeviceBuilder::device_guid_of` takes a function from an adapter
  name to the GUID to request, called in the wintun create loop with the name of each attempt. An unnamed adapter
  keeps upstream's move to the next `tun<N>` after a failed create, and requests that name's GUID. A fixed
  `device_guid` takes precedence; opening an existing adapter by name requests none.


## h3 0.0.8

The package archive checksum is `10872b55cfb02a821b69dc7cf8dc6a71d6af25eb9a79662bec4a9d016056b3be`.

- `src/frame.rs`: backport the decode-before-read ordering from upstream
  [PR #344](https://github.com/hyperium/h3/pull/344), commit
  [`c916ed5af1c6818c74fb86cc05a18e51ecc1fcb1`](https://github.com/hyperium/h3/commit/c916ed5af1c6818c74fb86cc05a18e51ecc1fcb1).
  Extend the same backpressure to DATA bodies: drain buffered bytes before polling QUIC again, preventing
  accumulating read-ahead and quadratic cursor walks. Upstream's changelog still ends at 0.0.8; master contains
  #344 but still polls QUIC first in `poll_data`. The broader [PR #328](https://github.com/hyperium/h3/pull/328)
  reworks buffering; [issue #386](https://github.com/hyperium/h3/issues/386) tracks truncated DATA. Propose the
  DATA-body extension upstream; it has not been submitted. Drop the frame-header backport when upgrading past
  #344, and recheck the DATA extension separately. Truncated finite DATA returns `H3_FRAME_ERROR` rather than
  clean EOF (RFC 9114 section 7.1); an explicit unframed marker preserves WebTransport EOF. Public-API regressions
  are in `crates/proxy/tests/h3_read_ahead.rs`; xhttp's lifecycle test checks error propagation without a panic.

- `src/config.rs`, `src/client/builder.rs`: a default-off legacy HTTP datagram switch advertises `0x276: 1`
  for MASQUE peers, alongside the standard setting. The default encoding is unchanged. The byte-level QUIC
  contracts are in `crates/proxy/tests/h3_settings.rs`; the off-switch golden was captured from unpatched 0.0.8.
- `src/ext.rs`: the fixed `CF_CONNECT_IP` protocol token sends and decodes Cloudflare WARP extended CONNECT
  requests. Existing protocol values and defaults are unchanged; there is no dynamic protocol API.
- `src/proto/headers.rs`: ordinary CONNECT omits `:scheme`/`:path` as RFC 9114 section 4.4 requires;
  extended CONNECT and other methods keep their original bytes. Consider reporting this fix upstream.
- `src/config.rs`, `src/client/builder.rs`: default-off omission of disabled extension settings, used only by
  MASQUE to match quic-go's IP and L4 SETTINGS profiles. Other H3 clients retain their original bytes.
- `src/config.rs`, `src/proto/frame.rs`: peer datagram support also recognizes and retains WARP's draft-00
  setting as a receive-side alias.
- `src/shared_state.rs`, `src/client/connection.rs`: a read-only poll for received peer datagram SETTINGS lets
  CONNECT-IP wait for and validate peer support without enabling h3's internal API feature.
- `src/proto/frame.rs`, `src/frame.rs`, `src/error/internal_error.rs`: the frame decoder discards an unknown
  frame's payload as it arrives instead of waiting to buffer it whole, and decides on the others from the frame
  header: a SETTINGS frame over 8 KiB is `Settings(Exceeded)`, a CANCEL_PUSH, GOAWAY or MAX_PUSH_ID longer than one
  varint is malformed, and a HEADERS or PUSH_PROMISE frame over the stream's limit is refused before its payload
  is read, as `H3_EXCESSIVE_LOAD` unless it is a request's first HEADERS frame. A stream that ends inside a
  discarded frame is an unexpected end, as one that ends inside any other frame is. quic-go does the same
  (`http3/frames.go:134`, `:182`, `server_conn.go:123-129`). Before this an unauthenticated peer could make a
  Hysteria 2 listener buffer a frame as long as a varint allows. The limit defaults to `u64::MAX`, so a client
  that sets no `max_field_section_size` decodes as before apart from the streamed discard and the SETTINGS cap.
  The decoder tests are `unknown_frame_is_discarded_as_it_arrives`,
  `a_long_headers_or_settings_frame_is_refused_from_its_header`, `a_long_push_promise_is_refused_by_its_type` and
  `poll_next_unknown_frame_cut_by_the_end`; `crates/proxy/src/server/hysteria2/tests.rs` holds the listener's.
- `src/server/connection.rs`, `src/connection.rs`: request streams and the peer's control stream take the
  connection's `max_field_section_size` as their HEADERS limit.
- `src/server/request.rs`, `src/tests/request.rs`: a request whose first HEADERS frame is refused that way gets
  upstream's 431 and `HeaderTooBig`, with its receive side stopped with `H3_EXCESSIVE_LOAD`, and the connection
  stays, as with quic-go. `header_too_big_response_from_server` now reports the encoded length the decoder saw,
  not the decoded size, so it no longer pins `actual_size`.
- `src/stream.rs`, `src/buf.rs`, `src/shared_state.rs`, `src/qpack/dynamic.rs`, `src/qpack/prefix_string/decode.rs`:
  backport upstream [PR #318](https://github.com/hyperium/h3/pull/318), commit
  [`18df8ceb`](https://github.com/hyperium/h3/commit/18df8ceb) (on master, unreleased; crates.io is still 0.0.8),
  fixing the 0.0.8 rustc warnings (unused `Decode` import, unused `err` without `tracing`, unread `StreamEnd::Reset`
  payload via `#[allow(dead_code)]`, and elided lifetime syntax) so `Cargo.toml` no longer needs
  `[lints.rust] warnings = "allow"`. Drop once upgrading past a release that includes #318.

- `src/qpack/prefix_string/mod.rs`: a QPACK string literal is Huffman-coded only when that is shorter than the raw
  octets, as Chromium's QPACK encoder and quic-go's choose; upstream always Huffman-codes. This changes every HTTP/3
  user, xhttp over HTTP/3, MASQUE, the NaiveProxy outbound and the HTTP/3 server's responses, but only the bytes of
  values whose Huffman form is not shorter (such as NaiveProxy's `padding` value, or the empty string, now `0x00`),
  which go out raw; a decoder reads both. `codec_8_empty` now expects the raw empty string;
  `a_value_huffman_does_not_shorten_goes_raw` checks a raw value. Withdraw by restoring the unconditional Huffman
  branch.
- `src/config.rs`, `src/client/builder.rs`, `src/connection.rs`: `client::Builder::open_qpack_streams(false)` opens
  no QPACK encoder or decoder stream, which RFC 9204 §4.2 lets an endpoint that uses no dynamic table skip; h3 never
  uses one. Chromium's client opens only its control stream (naiveproxy `v154.0.8037.49-5`). The default, `true`,
  opens both as upstream does. Withdraw by dropping the option.
- `src/config.rs`, `src/client/builder.rs`, `src/connection.rs`, `src/proto/frame.rs`, `src/stream.rs`:
  `client::Builder::grease_control_only(true)` greases as Chromium does (quiche `QuicSendControlStream::
  MaybeSendSettingsFrame`, `HttpEncoder::SerializeGreasingFrame`): one reserved setting `0x1f * N + 0x21` for a
  random 32-bit `N`, with a random 32-bit value, last in SETTINGS; then, in the same write
  (`UniStreamHeader::GreasedControl`), one reserved frame whose type takes another such `N` and whose payload is
  `N % 4` random octets; no grease stream and no grease frame on request streams. Chromium sorts SETTINGS by id,
  so its grease setting goes before `0x33` when `N` is 0; Concord's always goes last. Upstream, with
  `send_grease`, puts a zero-valued reserved setting first and greases with a stream and a request-stream frame;
  that stays the default. Withdraw by dropping the option, `SettingId::chromium_grease`,
  `encode_chromium_grease` and `UniStreamHeader::GreasedControl`.
- `src/client/builder.rs`, `src/client/connection.rs`, `src/connection.rs`, `src/proto/frame.rs`:
  `client::Builder::priority_update(Some(value))` writes an RFC 9218 PRIORITY_UPDATE for each request stream on the
  control stream before the request's HEADERS, as Chromium does before every request. The control stream is shared
  with `SendRequest` behind a `tokio::sync::Mutex` for this (`connection::write_shared`), for every user: a writer
  holds it to the end of its write, since quinn keeps one waker per stream and writers taking turns between polls
  could strand one, and flushes first what a writer dropped midway left queued, so the driver's SETTINGS and GOAWAY
  go out as before. `naive::h3_tests` opens two tunnels at once on a connection out of flow credit. `client::new`
  and `Builder::build` spell out `OpenStreams::SendStream = Connection::SendStream`, which `quic::Connection`
  already implies. The default, `None`, sends none. Received PRIORITY_UPDATE frames stay unknown frames and are
  ignored as before. Withdraw by dropping the option, the frame and the mutex.
- `src/quic.rs`, `src/frame.rs`, `src/stream.rs`, `src/connection.rs`, `src/client/stream.rs`:
  `quic::SendStream::poll_acked`, a provided method that does not wait, and `client::RequestStream::poll_acked`,
  which forwards to it, so a client can reset a request once every byte it sent is acknowledged. Only the
  NaiveProxy outbound calls it. Withdraw with the h3-quinn, quinn and quinn-proto changes below.
- Contracts for the client options: `naive::h3_tests::quic_tunnels_open_and_end_as_naiveproxy_does`.
- Known failure of the crate's own tests, which `cargo xtask test-vendor` runs and skips by name (the h3 suite's
  `skips` in `xtask/src/test_vendor.rs`, to be changed with it): `frame::tests::poll_data_unexpected_end`
  expects `UnexpectedEnd` while a truncated stream still holds a byte of DATA; with the `src/frame.rs` drain above
  (`16e5722e`) `poll_data` hands that byte out first and reports the end on the next poll.

## h3-quinn 0.0.10

The package archive checksum is `8b2e732c8d91a74731663ac8479ab505042fbf547b9a207213ab7fbcbfc4f8b4`.

- `src/lib.rs`: `SendStream::new` and `RecvStream::new` are public. The hysteria2 server reads the frame type a
  bidirectional stream opens with before h3 sees it, since sing-quic routes TCP requests (`0x401`) away from
  HTTP/3 that way (`hysteria2/service.go:337-355`), and hands h3 the other streams with those bytes in front.
  The clients build their streams as before.
- `src/lib.rs`: `RecvStream` holds its `quinn::RecvStream` and reads through `poll_read_chunk` instead of moving
  the stream into a boxed `read_chunk` future. Upstream leaves `stream` empty while a read waits, so
  `stop_sending` or `recv_id` on a stream whose read is pending unwraps `None` and panics; a NaiveProxy tunnel
  that ends while its reader waits stops its stream that way. `read_chunk` is cancel-safe and the poll keeps no
  state between calls, so a dropped read loses nothing; dropping `RecvStream` drops the quinn stream as before.
  Contract: `naive::h3_tests::a_quic_tunnel_ended_while_its_reader_waits_stops_the_stream_cancelled`.
- `src/lib.rs`: `SendStream` and `BidiStream` implement `poll_acked` through `quinn::SendStream::poll_acked`, a
  peer's STOP_SENDING becoming `StreamTerminated` and a lost connection its connection error. Withdraw with the h3
  change.

## tailscale v1.106.3-sing-box-1.15-mod.1

Go module `github.com/sagernet/tailscale@v1.106.3-sing-box-1.15-mod.1`, the release sing-box 1.15.0-beta.1 builds with,
wired into `crates/tsnet/go/go.mod` via `replace` and audited by `xtask`'s `vendor_patches` test against
`vendor/UPSTREAM.sha256` (regenerated from
`$(go env GOMODCACHE)/github.com/sagernet/tailscale@v1.106.3-sing-box-1.15-mod.1`). Its own `go.mod` names `sing` and
`sing-tun` revisions that are no longer published, so `crates/tsnet/go/go.mod` selects the ones it builds with.

- `*_test.go`: Go test sources, omitted.
- `ipn/store/stores.go`: upstream changes the cache before writing the file and skips writes of equal values.
  Restore the previous entry under the same lock on failure so the next attempt can persist a retired auth key.
  Drop this patch when upstream keeps failed writes out of the cache.
- `tsnet/tsnet.go`: `Server.Logout` logs out on the node's private `LocalBackend` as `ipnauth.Self`, so
  `crates/tsnet/go` does not go through the LocalAPI, which turns a dial timeout into an untyped HTTP 500 text.
  `Server.TailnetDial`, when set, makes the dials the node's dialer would make with netstack (DNS forwarding to a
  resolver in the tailnet, PeerAPI), so `crates/tsnet/go` makes them through Concord's own stack.
  `Server.ServePeerAPI` serves a connection a peer made to the node's PeerAPI, for the same host.
  `Server.HostLogin`, when set, keeps `Start` from calling `StartLoginInteractive`: `crates/tsnet/go/login.go` asks
  for the login itself, and a second request could spend a single-use auth key twice.
  `Server.WithholdAuthKey`, when set, is asked at `Start`, once the state store is open, whether to leave the auth key
  out: `crates/tsnet/go/authkey.go` keeps there which key the user has taken the login over from.
  `Server.ExtraRootCAs` sets the roots upstream's `tsd.System` already hands to the control client and DERP, which
  `tsnet` gives no way to set. `Server.PortMapDialer` is handed on as a `netmon` hook.
- `net/netmon/export.go`, `net/portmapper/upnp.go`: `Hooks.PortMapDialer`, when set, dials the port mapper's UPnP
  requests in place of `Hooks.Dialer`, and they are refused before they are dialed unless their host is the gateway's
  IP address, legacy services' included. `crates/tsnet/go` gives a node with a `dialer-proxy` a `Dialer` that goes
  through the proxy, while the port mapper's UPnP requests are for this network's gateway; their URLs come from the
  gateway's description and its redirects.
- `net/portmapper/upnp.go`: goupnp gives each service client a zero `http.Client`, so SOAP requests would dial with
  `http.DefaultTransport`, outside `netns`, the host's dialer and the limit above. They go through the port mapper's
  own client. `upnpMapping.Release` bounds its `DeletePortMapping` request, response included, to the five seconds
  `createMapping` has: closing the client waits for the release, so a gateway that accepts the request and never
  answers would otherwise keep a node from stopping.
- `net/portmapper/concord_test.go`: tests of the port mapper patches against a gateway on loopback, which
  `cargo xtask check-go` runs.
- `derp/derphttp/derphttp_client.go`: with `Server.Dialer` set, DERP connections are dialed with it, as control
  connections are: at the address the DERP map gives for the node, or by the node's name, unresolved, when the map
  gives none. Upstream resolves the name locally and dials DERP directly, past a `dialer-proxy`.
- `net/tsdial/tsdial.go`: a user dial to an address outside the tailnet goes through `SystemDial` when there is no
  route table, as it does with one. Upstream uses a plain `net.Dialer` there, past `Server.Dialer`, and the DNS
  forwarder's TCP queries are user dials.
- `ipn/ipnlocal/local.go`: `LocalBackend.ServePeerAPIConn` exports `handlePeerAPIConn`, which upstream reaches
  only from netstack.
- `ipn/ipnlocal/peerapi.go`: with netstack left out the PeerAPI listens on the fake listener, as on Android, so the
  advertised port is always 1: a kernel socket would never see the node's packets, and the host has to know the port.
- `wgengine/netstack/`, `tsnet/tsnet_netstack.go`, `tsnet/tsnet_netstack_omit.go`, `tsnet/tsnet.go`:
  `ts_omit_netstack` leaves gVisor and sing-tun out. The netstack package's upstream files are excluded by it, the
  added netstack_omit.go keeps the surface `tsnet` uses (nothing is intercepted, and every dial and listen of it
  fails), and the two sing-tun types in `Server`'s fields are aliases with a stand-in under the tag. Needs
  `ts_omit_gro` too, `Server.TailnetDial` for the dials and `Server.ServePeerAPI` for inbound PeerAPI.
- `control/controlhttp/client.go`: the error for both ports failing wraps both causes (`%w`, upstream `%v`), so a
  timeout stays recognisable.
- `control/controlclient/direct.go`: the control key fetch and the register response decode wrap their cause
  (`%w`, upstream `%v`), for the same reason.
- `control/controlclient/direct.go`, `control/controlhttp/client.go`: the transports for the control key and the Noise
  upgrade assign `Proxy` from the `useproxy` hook whether or not the feature is linked. They clone
  `http.DefaultTransport`, so with the feature omitted upstream leaves them on the environment's proxy.
- `net/dns/manager.go`: `Manager.SetConfigHook` hands every `Config` the resolver takes to a hook under `m.mu`
  (never a retry config kept in `m.config` after `compileConfig` fails), so `crates/tsnet/go` builds its digest from
  the installed DNS config instead of re-deriving `dnsConfigForNetmap` from `tailcfg.DNSConfig`. The hook must not
  block or call back into the manager. `Manager.QueryTailnet` is `Manager.Query` through `Resolver.QueryTailnet`.
- `net/dns/resolver/tsdns.go`: `Resolver.QueryTailnet` is `Resolver.Query`, local answers included, except that a name
  to be forwarded goes to split DNS routes alone and is `NXDOMAIN` when none covers it.
  `Resolver.TestOnlySetRoutesOnCloud` gives tests the routes of a cloud host. `Resolver.HandlePeerDNSQuery` answers
  at most 256 peers' queries at once, the bound `Manager.query` puts on local ones, and fails the rest at once:
  without netstack each holds connections Concord carries, and their buffers, until it ends.
- `net/dns/resolver/forwarder.go`: `setRoutes` passes what the cloud host offers to `setRoutesFrom`, which marks the
  route it adds for such a host; `resolversFor` with `splitOnly` passes over that route, the default route and
  `cloudHostFallback`. UDP sockets to resolvers are opened with `Server.ListenPacketFunc` when it is set, as
  magicsock's are: that is where `crates/tsnet/go` protects a socket and binds it to the device's network.
