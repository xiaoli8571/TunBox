use std::sync::Arc;

use concord_common::mesh::{MeshClaims, StateFile, TAILSCALE};
use concord_common::{DialEnv, NodeDialer, Outbound, SockOpts};
use concord_config::general::General;
use concord_config::mesh::TailscaleMesh;
use concord_config::{ConfigError, Profile};
use concord_dns::Resolver;
use concord_group::EnvFactory;
use concord_mesh::{SUFFIXES_FILE, StagedToken, TailscaleSpec};
use concord_platform::HomeDir;
use concord_tls::TrustStore;

use super::{ApplyError, Globals, Shared, sock_opts};
use crate::mesh_state::HomeFile;

pub(super) struct StagedMesh {
    token: StagedToken,
    pub(super) outbound: Arc<dyn Outbound>,
}

pub(super) type StagedClaims = (Option<StagedMesh>, Option<Arc<dyn MeshClaims>>);

/// Validates and stages `mesh.tailscale` claims for the profile being built without disturbing
/// the active runtime's claims. Tests using `Engine::with_mesh` may stand in when `mesh.tailscale`
/// is absent and a `TAILSCALE` policy is present.
pub(super) async fn stage_mesh(
    shared: &Shared,
    home: &Arc<HomeDir>,
    profile: &Profile,
    trust: &TrustStore,
) -> Result<StagedClaims, ApplyError> {
    if let Some(ts) = profile.mesh.tailscale.as_ref() {
        let dir = if ts.state_dir.is_empty() {
            "tailscale"
        } else {
            ts.state_dir.as_str()
        };
        let state_dir = home.confine_profile_subdir(dir).map_err(|err| {
            ApplyError::Config(ConfigError::new(format!("mesh.tailscale.state-dir: {err}")))
        })?;
        let custom_root_cas: Vec<Vec<u8>> =
            trust.custom().iter().map(|c| c.as_ref().to_vec()).collect();
        let remembered = (!ts.ephemeral).then(|| {
            let path = state_dir.join(SUFFIXES_FILE);
            Arc::new(HomeFile::new(home.clone(), path)) as Arc<dyn StateFile>
        });
        let staged = shared
            .mesh
            .stage(ts, &state_dir, &custom_root_cas, remembered)
            .await
            .map_err(|err| {
                ApplyError::Config(ConfigError::new(format!("mesh.tailscale: {err}")))
            })?;
        return Ok((
            Some(StagedMesh {
                token: staged.token,
                outbound: staged.outbound,
            }),
            Some(staged.claims),
        ));
    }
    let named = |name: &String| name == TAILSCALE;
    let carried = profile.proxies.iter().map(|proxy| &proxy.name).any(named)
        || profile.groups.iter().map(|group| &group.name).any(named);
    Ok((None, shared.test_mesh.clone().filter(|_| carried)))
}

pub(super) fn mesh_sock_opts(general: &General, ts: &TailscaleMesh) -> SockOpts {
    let mut opts = sock_opts(general);
    if !ts.interface_name.is_empty() {
        opts.interface = Some(Arc::from(ts.interface_name.as_str()));
    }
    if ts.routing_mark != 0 {
        opts.routing_mark = Some(ts.routing_mark);
    }
    opts
}

pub(super) fn tailscale_spec(
    shared: &Shared,
    home: &Arc<HomeDir>,
    profile: &Profile,
    staged: Option<StagedMesh>,
    dns: &Arc<Resolver>,
    nodes: Arc<dyn NodeDialer>,
) -> Result<Option<TailscaleSpec>, ApplyError> {
    let (Some(ts), Some(staged)) = (profile.mesh.tailscale.as_ref(), staged) else {
        return Ok(None);
    };
    home.create_dir_all(staged.token.state_dir())
        .map_err(|err| {
            ApplyError::Config(ConfigError::new(format!("mesh.tailscale.state-dir: {err}")))
        })?;
    let opts = mesh_sock_opts(&profile.general, ts);
    let env = DialEnv {
        sockets: shared.sockets.clone(),
        resolver: dns.outside_mesh(),
        nodes,
        events: shared.events.clone(),
        sock_opts: opts.clone(),
        tcp_concurrent: profile.general.tcp_concurrent,
        ipv6: profile.general.ipv6,
        mesh: None,
    };
    Ok(Some(staged.token.into_spec(env, opts)))
}

pub(super) fn dial_env(
    shared: &Shared,
    globals: &Globals,
    profile: &Profile,
    dns: &Arc<Resolver>,
    opts: &SockOpts,
) -> EnvFactory {
    let sockets = shared.sockets.clone();
    let resolver = dns.for_dial(Some(shared.tunnel.live_dns()));
    let events = shared.events.clone();
    let opts = opts.clone();
    let mesh = globals.mesh.clone();
    let (tcp_concurrent, ipv6) = (profile.general.tcp_concurrent, profile.general.ipv6);
    Arc::new(move |nodes: Arc<dyn NodeDialer>| DialEnv {
        sockets: sockets.clone(),
        resolver: resolver.clone(),
        nodes,
        events: events.clone(),
        sock_opts: opts.clone(),
        tcp_concurrent,
        ipv6,
        mesh: mesh.clone(),
    })
}
