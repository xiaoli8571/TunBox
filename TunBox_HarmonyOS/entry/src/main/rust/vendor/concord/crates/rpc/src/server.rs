use std::io::Write;
use std::sync::Arc;

use concord_api::ControlService;
use concord_proto::{MAX_MESSAGE, MAX_REPLY};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::channel::{Incoming, MessageChannel, MessageReader, MessageWriter, SendError};
use crate::session::Session;

const OUTBOX_DEPTH: usize = 16;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// The largest message taken from the peer.
    pub max_message: u64,
    /// The largest message sent to it.
    pub max_reply: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            max_message: MAX_MESSAGE,
            max_reply: MAX_REPLY,
        }
    }
}

pub struct Server<S: ControlService> {
    service: Arc<S>,
    config: ServerConfig,
}

/// One connection's delivery failures, reported once until a send succeeds again. Must not
/// reach the log stream: log entries are handed back to this writer, so reporting a send
/// failure through them feeds the failure into itself.
#[derive(Default)]
struct DeliveryFailures {
    reported: bool,
}

impl DeliveryFailures {
    fn report(&mut self, message: std::fmt::Arguments<'_>) {
        if !self.reported {
            self.reported = true;
            let _ = writeln!(std::io::stderr(), "[ERROR] {message}");
        }
    }

    fn delivered(&mut self) {
        self.reported = false;
    }
}

async fn write_loop<W: MessageWriter>(
    mut writer: W,
    mut outbox: mpsc::Receiver<Vec<u8>>,
    broken: CancellationToken,
) {
    let _broken = broken.drop_guard();
    let mut failures = DeliveryFailures::default();
    while let Some(message) = outbox.recv().await {
        match writer.send(message).await {
            Ok(()) => failures.delivered(),
            Err(SendError::Dropped(err)) => {
                failures.report(format_args!(
                    "server write error, dropped one message: {err}"
                ));
            }
            Err(SendError::Broken(err)) => {
                failures.report(format_args!("server write error: {err}"));
                return;
            }
        }
    }
}

impl<S: ControlService> Server<S> {
    pub fn new(service: Arc<S>) -> Self {
        Self::with_config(service, ServerConfig::default())
    }

    pub fn with_config(service: Arc<S>, config: ServerConfig) -> Self {
        Server { service, config }
    }

    pub fn service(&self) -> &S {
        &self.service
    }

    pub fn max_message(&self) -> u64 {
        self.config.max_message
    }

    /// Serves one connection until the peer closes it or a write breaks it.
    /// Everything the connection started is stopped before this returns: running
    /// requests are dropped and every subscription leaves its topic.
    pub async fn serve<C: MessageChannel>(&self, channel: C) {
        let (mut reader, writer) = channel.split();
        let (outbox, outgoing) = mpsc::channel(OUTBOX_DEPTH);
        let (serial, mut queue) = mpsc::unbounded_channel();
        let session = Session::new(self.service.clone(), self.config.clone(), outbox, serial);
        let broken = CancellationToken::new();
        let mut tasks = JoinSet::new();
        tasks.spawn(write_loop(writer, outgoing, broken.clone()));
        tasks.spawn(async move {
            while let Some(job) = queue.recv().await {
                job.await;
            }
        });

        loop {
            let received = tokio::select! {
                biased;
                () = broken.cancelled() => break,
                received = reader.recv() => received,
            };
            match received {
                Ok(Some(Incoming::Message(bytes))) => {
                    if let Some(reply) = session.handle(&bytes, &mut tasks) {
                        session.refuse(reply);
                    }
                }
                Ok(Some(Incoming::Oversized { len })) => session.refuse(session.oversized(len)),
                Ok(None) => break,
                Err(err) => {
                    if err.kind() != std::io::ErrorKind::UnexpectedEof {
                        tracing::error!("server read error: {err}");
                    }
                    break;
                }
            }
        }
        session.close();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::process::{Command, Stdio};

    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use super::write_loop;
    use crate::channel::{MessageWriter, SendError};

    const SCENARIO: &str = "CONCORD_RPC_DELIVERY_FAILURE_SCENARIO";

    /// Fails each message as its text says (`dropped <what>`, `broken <what>`, else delivered).
    struct Scripted {
        sent: mpsc::UnboundedSender<()>,
    }

    impl MessageWriter for Scripted {
        async fn send(&mut self, message: Vec<u8>) -> Result<(), SendError> {
            let text = String::from_utf8(message).unwrap();
            let outcome = match text.split_once(' ') {
                Some(("dropped", what)) => Err(SendError::Dropped(io::Error::other(what))),
                Some(("broken", what)) => Err(SendError::Broken(io::Error::other(what))),
                _ => Ok(()),
            };
            let _ = self.sent.send(());
            outcome
        }
    }

    struct Connection {
        outbox: mpsc::Sender<Vec<u8>>,
        sent: mpsc::UnboundedReceiver<()>,
        broken: CancellationToken,
    }

    impl Connection {
        fn open() -> Self {
            let (outbox, outgoing) = mpsc::channel(1);
            let (sent, sent_rx) = mpsc::unbounded_channel();
            let broken = CancellationToken::new();
            tokio::spawn(write_loop(Scripted { sent }, outgoing, broken.clone()));
            Connection {
                outbox,
                sent: sent_rx,
                broken,
            }
        }

        async fn send(&mut self, text: &str) {
            self.outbox.send(text.as_bytes().to_vec()).await.unwrap();
            self.sent.recv().await.unwrap();
        }
    }

    async fn two_connections() {
        let mut a = Connection::open();
        let mut b = Connection::open();
        a.send("dropped a1").await;
        a.send("dropped a2").await;
        b.send("dropped b1").await;
        b.send("delivered").await;
        a.send("dropped a3").await;
        a.send("delivered").await;
        a.send("dropped a4").await;
        b.send("broken b2").await;
        b.broken.cancelled().await;
        assert!(!a.broken.is_cancelled());
    }

    const CLOSED: &str = "CONCORD_RPC_CLOSED_STDERR_SCENARIO";

    async fn one_connection_reporting() {
        let mut a = Connection::open();
        a.send("dropped a1").await;
        a.send("delivered").await;
        a.send("broken a2").await;
        a.broken.cancelled().await;
    }

    /// A report that cannot be written is dropped and the connection carries on.
    #[test]
    fn a_report_to_a_closed_stderr_does_not_stop_the_writer() {
        if std::env::var_os(CLOSED).is_some() {
            io::Read::read_to_end(&mut io::stdin(), &mut Vec::new()).unwrap();
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(one_connection_reporting());
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "server::tests::a_report_to_a_closed_stderr_does_not_stop_the_writer",
                "--nocapture",
            ])
            .env(CLOSED, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stderr.take());
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }

    /// Each connection reports the first failure of a run of failures, whatever another
    /// connection does; the scenario runs in a child so that its stderr can be read.
    #[test]
    fn each_connection_reports_the_first_of_its_own_failures() {
        if std::env::var_os(SCENARIO).is_some() {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(two_connections());
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "server::tests::each_connection_reports_the_first_of_its_own_failures",
                "--nocapture",
            ])
            .env(SCENARIO, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        let reports: Vec<&str> = stderr
            .lines()
            .filter(|line| line.starts_with("[ERROR]"))
            .collect();
        assert_eq!(
            reports,
            [
                "[ERROR] server write error, dropped one message: a1",
                "[ERROR] server write error, dropped one message: b1",
                "[ERROR] server write error, dropped one message: a4",
                "[ERROR] server write error: b2",
            ],
            "{stderr}"
        );
    }
}
