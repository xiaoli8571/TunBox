use serde_json::{Value, json};

use super::{Losses, Report, Source, note, text_of};
use crate::Map;

#[derive(Clone, Copy)]
enum Scope {
    Inbound,
    System,
    Certificate,
    Host,
}

#[derive(Clone, Copy)]
enum Action {
    List,
    Server,
    Tailnet,
    Address,
    Flag,
    Remove,
}

use Action::*;
use Scope::*;

type Path = &'static [&'static str];

const RULES: &[(Scope, Path, Action)] = &[
    (Host, &["tun", "enable"], Flag),
    (Host, &["external-controller"], Address),
    (Host, &["external-controller-tls"], Address),
    (Host, &["external-controller-unix"], Address),
    (Host, &["external-controller-pipe"], Address),
    (Inbound, &["listeners"], List),
    (Inbound, &["tunnels"], List),
    (Inbound, &["ss-config"], Address),
    (Inbound, &["vmess-config"], Address),
    (Inbound, &["tuic-server", "enable"], Server),
    (Inbound, &["mesh", "tailscale", "inbound"], Tailnet),
    (Host, &["dns", "listen"], Address),
    (System, &["iptables", "enable"], Server),
    (System, &["ntp", "write-to-system"], Flag),
    (Certificate, &["tls", "custom-certificates"], Remove),
    (Certificate, &["tls", "custom-certifactes"], Remove),
];

pub fn restrict_source(root: &mut Map, source: &Source, report: &mut Report) -> Losses {
    restrict(root, Some(source), report)
}

pub fn withhold_host_effects(root: &mut Map, report: &mut Report) {
    restrict(root, None, report);
}

fn restrict(root: &mut Map, source: Option<&Source>, report: &mut Report) -> Losses {
    let mut losses = Losses::new();
    for &(scope, at, action) in RULES {
        let allowed = match (source, scope) {
            (None, _) => matches!(scope, Certificate),
            (Some(s), Inbound) => s.inbounds,
            (Some(s), System | Certificate) => s.system,
            (Some(_), Host) => true,
        };
        if allowed {
            continue;
        }
        let path = match (action, at) {
            (Server, [parent @ .., "enable"]) => parent,
            _ => at,
        };
        let Some((key, parents)) = path.split_last() else {
            continue;
        };
        let Some(map) = parents
            .iter()
            .try_fold(&mut *root, |m, k| m.get_mut(*k)?.as_object_mut())
        else {
            continue;
        };
        let value = match (scope, action) {
            (Host, Flag) => map.entry(*key).or_insert(Value::Bool(false)),
            _ => match map.get_mut(*key) {
                Some(value) => value,
                None => continue,
            },
        };
        let count = match action {
            List => std::mem::replace(value, json!([]))
                .as_array()
                .map_or(0, Vec::len),
            Address => {
                let old = std::mem::replace(value, json!(""));
                usize::from(old.as_str().is_some_and(|s| !s.is_empty()))
            }
            Server => {
                let old = std::mem::replace(value, json!({"enable": false}));
                usize::from(old.get("enable") == Some(&Value::Bool(true)))
            }
            Flag => usize::from(std::mem::replace(value, Value::Bool(false)) == Value::Bool(true)),
            Tailnet => {
                let open = ["tcp", "udp"].iter().any(|k| {
                    value
                        .get(*k)
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty())
                });
                map.shift_remove(*key);
                usize::from(open && map.get("enable") == Some(&Value::Bool(true)))
            }
            Remove => {
                map.remove(*key);
                1
            }
        };
        if count == 0 && !matches!(action, Tailnet) {
            continue;
        }
        if source.is_some() {
            note(&mut report.removed, text_of(path));
            if matches!(scope, Inbound) && count != 0 {
                losses.push((at, count));
            }
        } else {
            note(&mut report.host_effects, text_of(path));
        }
    }
    if source.is_some_and(|s| !s.system)
        && root
            .get("tls")
            .and_then(Value::as_object)
            .is_some_and(Map::is_empty)
    {
        root.remove("tls");
    }
    losses
}
