//! A sing-mux session served to, or one stream opened over, a peer whose bytes the
//! `mux_session` fuzz target chooses.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::fuzzing::{Input, Peer, cuts, runtime};
use concord_common::sync::lock;
use concord_common::{Address, BoxStream, Tasks};
use tokio::io::AsyncReadExt;

use super::server::{OnMuxStream, serve_session};
use super::wire::client_stream;
use super::{MuxProtocol, MuxStreamKind};

/// Below all timers for sessions compared across fragmentations. The h2mux server's
/// initial SETTINGS can time out sooner, and its outcomes are excluded from comparison.
const DEADLINE: Duration = Duration::from_secs(4);
/// Below the fewest streams any session holds before it refuses or queues one (h2mux's 250
/// concurrent), so with fewer, which streams are served cannot hang on when handlers ran.
const STREAM_LIMIT: usize = 250;
/// Under the h2mux stream window, so no stream's flow control hangs on when it was read.
const MAX_INPUT: usize = 60_000;
const READ_SIZE: usize = 4096;
const KINDS: [MuxStreamKind; 3] = [
    MuxStreamKind::Tcp,
    MuxStreamKind::Udp,
    MuxStreamKind::UdpAddr,
];

/// A stream a served session handed out: its request, what it read, and how its reading
/// ended, if it did.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Served {
    pub(crate) request: String,
    pub(crate) data: Vec<u8>,
    pub(crate) end: Option<Result<(), io::ErrorKind>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Session {
    /// Still running at [`DEADLINE`].
    Waiting,
    Ended(Result<(), io::ErrorKind>),
}

/// How reading a client stream ended: cleanly, or with the error's kind and text.
pub(crate) type StreamEnd = Result<(), (io::ErrorKind, String)>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Served(Session, Vec<Served>),
    Opened(Vec<u8>, StreamEnd),
}

/// Reads a flag byte, a count of cut marks and the marks, then takes the rest as what the
/// peer sends. With flag bit 0 clear a session is served to it, refusing an unpadded one
/// when bit 1 is set; with bit 0 set a client stream is opened over it, of the kind bits 2-3
/// pick. Either must come to the same outcome whatever pieces the bytes arrive in, as long
/// as the session is still running once they are all read. An h2mux session is served but
/// not compared: the vendored h2 answers a client that breaks the protocol (a stream opened
/// after its own GOAWAY, DATA after END_STREAM) by closing the connection or resetting the
/// stream according to whether the server has yet let go of that stream, which depends on
/// when the reads ended.
pub(crate) fn run(data: &[u8]) -> Option<Outcome> {
    let mut input = Input::new(data);
    let flags = input.u8();
    let marks = input.marks();
    let bytes = input.rest();
    let bytes = bytes.get(..MAX_INPUT).unwrap_or(bytes);
    let cuts = cuts(&marks, bytes.len());

    if flags & 1 == 0 {
        let padding = flags & 2 != 0;
        let (session, served) = serve(bytes, &[], padding)?;
        let (in_pieces, served_in_pieces) = serve(bytes, &cuts, padding)?;
        let h2mux = bytes.get(1) == Some(&MuxProtocol::H2Mux.id());
        if !h2mux && served.len().max(served_in_pieces.len()) < STREAM_LIMIT {
            assert_eq!(
                in_pieces, session,
                "the session ended apart cut at {cuts:?}"
            );
            if session == Session::Waiting {
                assert_eq!(
                    served_in_pieces, served,
                    "streams read apart cut at {cuts:?}"
                );
            }
        }
        return Some(Outcome::Served(session, served));
    }
    let kind = KINDS.get(usize::from(flags >> 2) % KINDS.len()).copied()?;
    let (data, end) = open(bytes, &[], kind)?;
    let in_pieces = open(bytes, &cuts, kind)?;
    assert!(data.len() <= bytes.len(), "read more than the peer sent");
    assert_eq!(
        in_pieces,
        (data.clone(), end.clone()),
        "read apart cut at {cuts:?}"
    );
    Some(Outcome::Opened(data, end))
}

/// Serves a session to a peer that sends `bytes` and then goes quiet. Its handlers keep
/// every stream open, so no stream ends because a handler happened to run first.
fn serve(bytes: &[u8], cuts: &[usize], padding: bool) -> Option<(Session, Vec<Served>)> {
    let runtime = runtime().ok()?;
    let served = Arc::new(Mutex::new(Vec::new()));
    let on_stream: OnMuxStream = {
        let served = served.clone();
        Arc::new(move |request, stream| {
            let request = format!("{:?} {}", request.kind, request.destination);
            Box::pin(hold(served.clone(), request, stream))
        })
    };
    let peer = Box::new(Peer::new(bytes, cuts, true));
    let session = runtime.block_on(async {
        let tasks = Tasks::current(Default::default(), Default::default());
        let serving = serve_session(peer, padding, &tasks, on_stream);
        match tokio::time::timeout(DEADLINE, serving).await {
            Ok(ended) => Session::Ended(ended.map_err(|err| err.kind())),
            Err(_) => Session::Waiting,
        }
    });
    let mut served = std::mem::take(&mut *lock(&served));
    served.sort();
    Some((session, served))
}

async fn hold(served: Arc<Mutex<Vec<Served>>>, request: String, mut stream: BoxStream) {
    let at = {
        let mut served = lock(&served);
        served.push(Served {
            request,
            data: Vec::new(),
            end: None,
        });
        served.len() - 1
    };
    let mut buf = vec![0; READ_SIZE];
    let end = loop {
        match stream.read(&mut buf).await {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Some(entry) = lock(&served).get_mut(at) {
                    entry
                        .data
                        .extend_from_slice(buf.get(..n).unwrap_or_default());
                }
            }
            Err(err) => break Err(err.kind()),
        }
    };
    if let Some(entry) = lock(&served).get_mut(at) {
        entry.end = Some(end);
    }
    std::future::pending::<()>().await;
    drop(stream);
}

/// Opens a client stream over a peer that sends `bytes` and closes, and reads it to its end.
fn open(bytes: &[u8], cuts: &[usize], kind: MuxStreamKind) -> Option<(Vec<u8>, StreamEnd)> {
    let runtime = runtime().ok()?;
    let peer: BoxStream = Box::new(Peer::new(bytes, cuts, false));
    let mut stream = client_stream(peer, kind, &Address::new("example.com", 443)).ok()?;
    runtime.block_on(async {
        let mut data = Vec::new();
        let mut buf = vec![0; READ_SIZE];
        let end = loop {
            match stream.read(&mut buf).await {
                Ok(0) => break Ok(()),
                Ok(n) => data.extend_from_slice(buf.get(..n).unwrap_or_default()),
                Err(err) => break Err((err.kind(), err.to_string())),
            }
        };
        Some((data, end))
    })
}

#[cfg(test)]
mod seeds {
    //! The seed corpus `mux_session` starts from: a stream over each protocol, padded or not,
    //! and the answers a client stream reads. `CONCORD_BLESS=1` rewrites it.

    use concord_common::fuzzing::encode_marks;

    use super::*;
    use crate::singmux::wire::encode_stream_request;

    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const DEST: &str = "Tcp example.com:443";

    fn request() -> Vec<u8> {
        encode_stream_request(MuxStreamKind::Tcp, &Address::new("example.com", 443)).unwrap()
    }

    fn smux(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![1, cmd];
        out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        out.extend_from_slice(&sid.to_le_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn yamux(kind: u8, flags: u16, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0, kind];
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&sid.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn h2(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        out.extend_from_slice(&[kind, flags]);
        out.extend_from_slice(&sid.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn padded(frames: &[&[u8]]) -> Vec<u8> {
        let mut out = vec![1, 0, 1, 0, 4, 0, 0, 0, 0];
        for (at, frame) in frames.iter().enumerate() {
            out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
            out.extend_from_slice(&(at as u16 * 3).to_be_bytes());
            out.extend_from_slice(frame);
            out.resize(out.len() + at * 3, 0);
        }
        out
    }

    fn input(flags: u8, marks: &[u16], bytes: &[u8]) -> Vec<u8> {
        [vec![flags], encode_marks(marks), bytes.to_vec()].concat()
    }

    fn stream(data: &[u8], end: Option<Result<(), io::ErrorKind>>) -> Served {
        Served {
            request: DEST.to_owned(),
            data: data.to_vec(),
            end,
        }
    }

    fn seeds() -> Vec<(&'static str, Vec<u8>, Outcome)> {
        let first = [request(), b"hello".to_vec()].concat();
        let smux_one = [
            vec![0, 0],
            smux(0, 3, &[]),
            smux(2, 3, &first),
            smux(1, 3, &[]),
        ]
        .concat();
        let smux_two = [
            vec![0, 0],
            smux(0, 3, &[]),
            smux(0, 5, &[]),
            smux(2, 5, &first),
            smux(2, 3, &request()),
            smux(4, 3, &[0; 8]),
            smux(2, 3, b"world"),
            smux(1, 5, &[]),
        ]
        .concat();
        let yamux_one = [
            vec![0, 1],
            yamux(0, 1, 1, &first),
            yamux(2, 1, 0, &[]),
            yamux(0, 4, 1, &[]),
        ]
        .concat();
        let headers = [&[0x82, 0x87, 0x84, 0x01, 11][..], b"example.com"].concat();
        let h2mux_one = [
            vec![0, 2],
            H2_PREFACE.to_vec(),
            h2(4, 0, 0, &[]),
            h2(1, 4, 1, &headers),
            h2(0, 1, 1, &first),
        ]
        .concat();
        let smux_frames = [smux(0, 3, &[]), smux(2, 3, &first), smux(1, 3, &[])];
        let smux_padded = padded(&[&smux_frames[0], &smux_frames[1], &smux_frames[2]]);
        let error = [&[1, 5][..], b"nope!"].concat();
        let waiting = |served| Outcome::Served(Session::Waiting, served);
        let hello = || vec![stream(b"hello", Some(Ok(())))];
        vec![
            (
                "smux_one_stream",
                input(0, &[], &smux_one),
                waiting(hello()),
            ),
            (
                "smux_two_streams_cut",
                input(0, &[9, 40, 41], &smux_two),
                waiting(vec![stream(b"hello", Some(Ok(()))), stream(b"world", None)]),
            ),
            (
                "yamux_one_stream",
                input(0, &[13, 30], &yamux_one),
                waiting(hello()),
            ),
            (
                "h2mux_one_stream",
                input(0, &[24, 70], &h2mux_one),
                waiting(hello()),
            ),
            (
                "smux_padded",
                input(2, &[5, 11, 60], &smux_padded),
                waiting(hello()),
            ),
            (
                "unpadded_refused",
                input(2, &[], &smux_one),
                Outcome::Served(Session::Ended(Err(io::ErrorKind::InvalidData)), vec![]),
            ),
            (
                "client_status_then_data",
                input(1, &[1], b"\0answer"),
                Outcome::Opened(b"answer".to_vec(), Ok(())),
            ),
            (
                "client_error_message",
                input(5, &[2, 4], &error),
                Outcome::Opened(
                    Vec::new(),
                    Err((io::ErrorKind::Other, "remote error: nope!".to_owned())),
                ),
            ),
        ]
    }

    #[test]
    fn mux_session_seeds_are_current_and_reach_their_point() {
        let seeds = seeds();
        for (name, bytes, outcome) in &seeds {
            assert_eq!(run(bytes).as_ref(), Some(outcome), "{name}");
        }
        concord_test_support::fuzz_seeds::check(
            "mux_session",
            seeds.into_iter().map(|(name, bytes, _)| (name, bytes)),
        );
    }
}
