use super::{R, skip};
use crate::lenient::Fields;
use crate::listener::{Binds, MieruServer, MieruTransport};

/// `listener/inbound/mieru.go:27-34,114-200`.
pub(super) fn mieru_server(f: &mut Fields<'_>, binds: &Binds) -> R<MieruServer> {
    f.require("transport");
    f.require("users");
    f.unset()?;
    let transport = match f.string("transport")?.as_str() {
        "TCP" => MieruTransport::Tcp,
        "UDP" => MieruTransport::Udp,
        _ => return skip("transport must be TCP or UDP"),
    };
    let users = f.string_map("users")?;
    let traffic_pattern = f.string("traffic-pattern")?;
    let user_hint_is_mandatory = f.boolean("user-hint-is-mandatory")?;
    let tcp_idle_timeout: i64 = f.loose("tcp-idle-timeout", 0)?;
    if matches!(binds, Binds::Ports { ports, .. } if ports.is_empty()) {
        return skip("port is not set");
    }
    let Ok(tcp_idle_timeout_secs) = u64::try_from(tcp_idle_timeout) else {
        return skip("invalid TCP idle timeout: minimum supported value is 60");
    };
    let server = MieruServer {
        transport,
        users,
        traffic_pattern,
        user_hint_is_mandatory,
        tcp_idle_timeout_secs,
    };
    if let Err(reason) = server.check() {
        return skip(reason);
    }
    Ok(server)
}
