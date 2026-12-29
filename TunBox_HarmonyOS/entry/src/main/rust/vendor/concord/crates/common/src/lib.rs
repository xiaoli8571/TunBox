//! Small types and traits shared across layers. `addr` and `meta` have no async
//! dependency, so `concord-config` and `concord-rules` can use them without tokio.

pub mod addr;
pub mod backoff;
pub mod budget;
pub mod cidr;
pub mod clock;
pub mod domain;
pub mod exchange_query;
pub mod meta;
pub mod options;
pub mod pressure;
pub mod quota;
pub mod redirect;
pub mod sync;
mod timing;
pub mod tls_wire;
#[cfg(feature = "io")]
pub mod waiters;
mod window;
pub mod xhttp;
#[cfg(any(test, feature = "zstd"))]
pub mod zstd;

#[cfg(feature = "io")]
pub mod addr_codec;
#[cfg(feature = "io")]
pub mod conn;
#[cfg(feature = "io")]
pub mod dial;
#[cfg(feature = "io")]
pub mod dns_relay;
#[cfg(feature = "io")]
pub mod error;
#[cfg(feature = "io")]
pub mod event;
#[cfg(feature = "io")]
pub mod flow;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
#[cfg(feature = "io")]
pub mod intercept;
#[cfg(feature = "io")]
pub mod layered;
#[cfg(feature = "io")]
pub mod linger;
pub mod mesh;
#[cfg(feature = "io")]
pub mod outbound;
#[cfg(feature = "io")]
mod owned_tcp;
#[cfg(feature = "io")]
pub mod packet;
#[cfg(feature = "io")]
pub mod query_trail;
#[cfg(feature = "io")]
pub mod scripts;
#[cfg(feature = "io")]
pub mod serve;
#[cfg(feature = "io")]
pub mod stream;
#[cfg(feature = "io")]
pub mod stream_buffer;
#[cfg(feature = "io")]
pub mod task;

/// The core's own name: the process of the connections it opens itself and the implementation it
/// reports to hosts.
pub const CORE_NAME: &str = "concord";

/// What end users see this core called: the MITM CA's subject and the Android TUN device. The
/// embedding app sets `CONCORD_PRODUCT_NAME` when it builds Concord.
pub const PRODUCT_NAME: &str = match option_env!("CONCORD_PRODUCT_NAME") {
    Some(name) => name,
    None => "Concord",
};

pub use addr::{Address, Host, IpVersion, Network, ip4p_target};
pub use clock::ClockOffset;
pub use meta::{
    DnsMode, FlowKey, FlowMeta, HttpFacts, InboundInfo, InboundKind, ProcessInfo, RouteState,
    Special, UdpFlow, next_conn,
};
pub use options::{CoreOptions, DEFAULT_TEST_URL, FindProcessMode, LogLevel, TestUrl, TunnelMode};
#[cfg(any(test, feature = "testing"))]
pub use pressure::memory_pressure;
pub use pressure::{MemoryPressure, under_memory_pressure};
pub use timing::{ConnStep, ConnTiming};
pub use window::{H2WindowLimit, QuicWindowLimit};

#[cfg(feature = "io")]
pub use conn::{ConnEnd, ConnFailure, ConnMeta, ConnRecord, EndReason, FailureKind};
#[cfg(feature = "io")]
pub use error::{CoreError, Joined, io_error, is_refused, no_retry, shared};
#[cfg(feature = "io")]
pub use event::{
    Change, CoreEvent, DelayResult, DnsRecord, EventSink, Fetch, GeneralView, Initiator, LogRecord,
    NullSink, Origin, Refresh, ResourceKind, ResourcePhase, ResourceUpdate, RouteStamp, RouteView,
    SUPERSEDED, ScriptNotification, StateChange, TrafficDelta, TunView,
};
#[cfg(feature = "io")]
pub use flow::{
    Answer, FlowHandler, IcmpAnswer, Replies, ReplyOut, ReplySource, SocketWatch, SocketWatcher,
    UdpAssoc, UdpReply,
};
#[cfg(feature = "io")]
pub use outbound::{
    DialCx, DialEnv, Found, HostResolver, LookupIps, NodeDialer, Outbound, OutboundInfo,
    OutboundKind, SockOpts, SocketFactory, Underlay, arrange, candidates,
};
#[cfg(feature = "io")]
pub use owned_tcp::{Guarded, OwnedTcp, TcpRead};
#[cfg(feature = "io")]
pub use packet::{
    Datagram, PacketBuf, PacketSession, PacketSessionExt, RecvBatch, SendFuture, UdpIp, UdpPayload,
    recv_packet, send_packet,
};
#[cfg(feature = "io")]
pub use stream::{
    Attached, BoxRead, BoxStream, BoxWrite, DirectIo, PeekedStream, RawSocket, Stream,
    split_with_lock,
};
#[cfg(feature = "io")]
pub use task::Tasks;
