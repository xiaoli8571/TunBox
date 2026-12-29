mod chunk;
pub(crate) mod crypto;
mod legacy;
pub(crate) mod udp;
pub(crate) mod window;

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
};
use concord_config::proxy::{ProxyDef, SsOpts, SsPlugin, TlsOpts};
use concord_transport::{
    Layer, ObfsMode, ObfsOptions, TransportStack, V2rayPluginOptions, WsOptions,
};
use shadowsocks::context::SharedContext;
use shadowsocks::crypto::CipherKind;

use self::crypto::{ClientStream, SsKey, client_context, parse_method};
use self::udp::SsUdp;
use crate::ctx::{BuildCtx, BuildError, Clock};
use crate::dgram::UdpRelay;
use crate::lazy::Kick;
use crate::link::shadow_tls_layer;
use crate::node::Link;
use crate::tlsmap::{TlsSpec, connector};
use crate::uot;

struct Shadowsocks {
    info: OutboundInfo,
    link: Link,
    key: SsKey,
    context: SharedContext,
    uot: Option<u8>,
    clock: Clock,
}

impl Shadowsocks {
    async fn open(&self, cx: &DialCx<'_>, target: &Address) -> io::Result<ClientStream<BoxStream>> {
        let stream = self.link.open(cx).await?;
        Ok(ClientStream::new(
            stream,
            self.context.clone(),
            &self.key,
            target,
        ))
    }
}

#[async_trait]
impl Outbound for Shadowsocks {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        Ok(Box::new(Kick::new(self.open(cx, dst).await?)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if let Some(version) = self.uot {
            let stream = self.open(cx, &uot::destination(version)).await?;
            return uot::session(Box::new(stream), version, hint, self.link.tasks());
        }
        let server = self.link.server_socket(cx).await?;
        let key = &self.key;
        let codec = SsUdp::new(key.kind, key.key(), key.identity_keys(), self.clock.clone())?;
        let session = UdpRelay::open(&self.link.egress, cx, server, codec, None).await?;
        Ok(Arc::new(session))
    }
}

fn plugin_link(def: &ProxyDef, opts: &SsOpts, ctx: &BuildCtx) -> Result<Link, BuildError> {
    let mut tls = None;
    let mut sni = opts.server.clone();
    let mut transport_host = opts.server.clone();
    let layers = match &opts.plugin {
        None => Vec::new(),
        Some(SsPlugin::Obfs { mode, host }) => {
            let mode = match mode.as_str() {
                "tls" => ObfsMode::Tls,
                "http" => ObfsMode::Http,
                other => return Err(BuildError::invalid(format!("obfs mode error: {other}"))),
            };
            vec![Layer::SimpleObfs(ObfsOptions {
                mode,
                host: host.clone(),
                port: opts.port.to_string(),
                clock: ctx.clock.clone(),
            })]
        }
        Some(SsPlugin::V2ray(plugin) | SsPlugin::Gost(plugin)) => {
            if plugin.mode != "websocket" {
                return Err(BuildError::invalid(format!(
                    "obfs mode error: {}",
                    plugin.mode
                )));
            }
            let header_host = plugin
                .headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("host"))
                .map(|(_, value)| value.clone())
                .filter(|value| !value.is_empty());
            sni = header_host.unwrap_or_else(|| plugin.host.clone());
            if plugin.tls {
                let node_tls = TlsOpts {
                    enabled: true,
                    server_name: sni.clone(),
                    alpn: vec!["http/1.1".to_string()],
                    skip_cert_verify: plugin.skip_cert_verify,
                    fingerprint: plugin.fingerprint.clone(),
                    certificate: plugin.certificate.clone(),
                    private_key: plugin.private_key.clone(),
                    name_cert_verify: plugin.name_cert_verify.clone(),
                    client_fingerprint: "none".to_string(),
                    ech: plugin.ech.clone(),
                    ..TlsOpts::default()
                };
                let spec = TlsSpec {
                    sni: sni.clone(),
                    alpn: node_tls.alpn.clone(),
                };
                tls = Some(connector(&node_tls, spec, ctx, true)?);
            }
            let options = V2rayPluginOptions {
                host: plugin.host.clone(),
                ws: WsOptions {
                    path: plugin.path.clone(),
                    headers: plugin
                        .headers
                        .iter()
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect(),
                    max_early_data: 0,
                    early_data_header_name: String::new(),
                    v2ray_http_upgrade: plugin.v2ray_http_upgrade,
                    v2ray_http_upgrade_fast_open: plugin.v2ray_http_upgrade_fast_open,
                    random_host: false,
                },
                mux: plugin.mux,
            };
            vec![if matches!(&opts.plugin, Some(SsPlugin::Gost(_))) {
                Layer::GostPlugin(options)
            } else {
                Layer::V2rayPlugin(options)
            }]
        }
        Some(SsPlugin::Jls(plugin)) => {
            transport_host = plugin.host.clone();
            vec![crate::link::jls_layer(
                plugin,
                &opts.client_fingerprint,
                ctx,
            )?]
        }
        Some(SsPlugin::ShadowTls(plugin)) => {
            transport_host = plugin.host.clone();
            vec![shadow_tls_layer(plugin, &opts.client_fingerprint, ctx)?]
        }
    };
    Ok(Link {
        tls: tls.map(Box::new),
        sni_fallback: sni,
        stack: TransportStack::new(layers, ctx.tasks.clone()),
        transport_host,
        ..Link::plain(def, &opts.server, opts.port, &ctx.tasks)
    })
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &SsOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    if matches!(opts.cipher.as_str(), "chacha20" | "xchacha20") {
        return legacy::build(def, opts, ctx);
    }
    let kind = parse_method(&opts.cipher)?;
    if opts.password.is_empty() && !kind.is_none() && !kind.is_aead_2022() {
        return Err(BuildError::invalid("missing password"));
    }
    let key = SsKey::new(kind, &opts.password)?;
    if !key.identity_keys().is_empty()
        && matches!(
            kind,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
                | CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305
        )
    {
        return Err(BuildError::invalid(
            "Shadowsocks 2022 EIH support only available in AES ciphers",
        ));
    }
    if kind.is_aead_2022() {
        let clock = ctx.clock.clone();
        shadowsocks::relay::tcprelay::set_clock(Box::new(move || clock()));
    }
    let link = plugin_link(def, opts, ctx)?;
    let info = link.egress.info(
        OutboundKind::Shadowsocks,
        &opts.server,
        opts.port,
        def.common.udp,
    );
    let version = uot_version(opts)?;
    let uot = opts.udp_over_tcp.then_some(version);
    Ok(Arc::new(Shadowsocks {
        info,
        link,
        key,
        context: client_context(kind),
        uot,
        clock: ctx.clock.clone(),
    }))
}

fn uot_version(opts: &SsOpts) -> Result<u8, BuildError> {
    match opts.udp_over_tcp_version {
        0 | uot::LEGACY_VERSION => Ok(uot::LEGACY_VERSION),
        2 => Ok(2),
        other => Err(BuildError::invalid(format!(
            "ss {} unknown udp over tcp protocol version: {other}",
            opts.server
        ))),
    }
}

#[cfg(test)]
mod tests {
    use concord_config::proxy::ProxyKind;
    use concord_config::{Capabilities, ProxyParse, parse_proxy};
    use concord_tls::TrustStore;
    use serde_json::json;

    use super::*;

    fn built(cipher: &str, password: &str) -> Result<(), String> {
        let node = json!({
            "name": "n", "type": "ss", "server": "127.0.0.1", "port": 8388,
            "cipher": cipher, "password": password,
        });
        let Some(map) = node.as_object() else {
            unreachable!()
        };
        let Ok(ProxyParse::Ok(def)) = parse_proxy(map, &Capabilities::full()) else {
            panic!("{cipher} did not parse");
        };
        let ProxyKind::Ss(opts) = &def.kind else {
            unreachable!()
        };
        let ctx = BuildCtx::new(
            TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        build(&def, opts, &ctx)
            .map(drop)
            .map_err(|err| err.to_string())
    }

    #[test]
    fn a_password_derived_cipher_refuses_an_empty_password_as_mihomo_does() {
        for cipher in [
            "aes-128-gcm",
            "aes-256-gcm",
            "aes-128-ccm",
            "aes-256-ccm",
            "aes-128-gcm-siv",
            "aes-256-gcm-siv",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
            "aes-128-ctr",
            "aes-192-ctr",
            "aes-256-ctr",
            "aes-128-cfb",
            "aes-192-cfb",
            "aes-256-cfb",
            "rc4-md5",
            "chacha20-ietf",
            "chacha20",
            "xchacha20",
        ] {
            assert_eq!(
                built(cipher, ""),
                Err("missing password".into()),
                "{cipher}"
            );
            assert_eq!(built(cipher, "p"), Ok(()), "{cipher}");
        }
        assert_eq!(built("none", ""), Ok(()));
        let aead_2022 = built("2022-blake3-aes-128-gcm", "");
        assert!(
            aead_2022
                .as_ref()
                .is_err_and(|err| err.starts_with("shadowsocks password: ")),
            "{aead_2022:?}"
        );
    }
}
