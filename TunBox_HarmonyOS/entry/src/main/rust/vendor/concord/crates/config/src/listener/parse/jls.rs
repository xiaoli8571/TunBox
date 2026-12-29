use concord_common::{Address, addr::split_inner_host_port};

use super::super::{JlsServer, JlsUser};
use super::{R, skip, user_list};
use crate::error::Result;
use crate::lenient::Fields;

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

/// `jls-config` (`listener/inbound/jls.go`, `transport/jls/jls.go:121-148`).
pub(super) fn jls(f: &mut Fields<'_>) -> Result<Option<R<JlsServer>>> {
    let Some(mut block) = f.sub("jls-config")? else {
        return Ok(None);
    };
    let enable = block.boolean("enable")?;
    let users = user_list(&mut block, "users", jls_user)?;
    let sni = block.string("sni")?;
    let dest = block.string("dest")?;
    let alpn = block.strings("alpn")?;
    let proxy = block.string("proxy")?;
    let rate_limit = block.u64("rate-limit")?;
    block.finish()?;
    if !enable {
        return Ok(None);
    }
    Ok(Some(checked(
        dest,
        sni,
        users,
        if alpn.is_empty() {
            DEFAULT_ALPN.into_iter().map(str::to_owned).collect()
        } else {
            alpn
        },
        proxy,
        rate_limit,
    )))
}

pub(super) fn jls_user(u: &mut Fields<'_>) -> Result<JlsUser> {
    Ok(JlsUser {
        username: u.string("username")?,
        password: u.string("password")?,
    })
}

fn checked(
    dest: String,
    mut sni: String,
    users: Vec<JlsUser>,
    alpn: Vec<String>,
    proxy: String,
    rate_limit: u64,
) -> R<JlsServer> {
    if dest.is_empty() {
        return skip("jls: dest is required");
    }
    let Some((dest_host, port)) = split_inner_host_port(&dest) else {
        return skip(format!("jls: invalid dest address {dest:?}"));
    };
    if sni.is_empty() {
        sni = dest_host.to_owned();
    }
    if users.is_empty() {
        return skip("jls: at least one user is required");
    }
    for user in &users {
        if user.username.is_empty() {
            return skip("jls: username is required");
        }
        if user.password.is_empty() {
            return skip("jls: password is required");
        }
    }
    Ok(JlsServer {
        users,
        sni,
        dest: Address::new(dest_host, port),
        alpn,
        proxy,
        rate_limit,
    })
}
