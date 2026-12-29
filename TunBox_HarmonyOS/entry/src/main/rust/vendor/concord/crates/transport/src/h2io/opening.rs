use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use concord_common::sync::lock;
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::{H2Body, Incoming, Open, Opening, ResponseCheck, Waiting};
use super::{by_deadline, h2_io_error, open_timed_out, stopped};

/// Decides the open once and resets the stream on every way out but success, also when the task
/// that owns it is dropped before its first poll.
struct Owner {
    open: Arc<Mutex<Open>>,
    abandoned: oneshot::Receiver<()>,
}

impl Owner {
    fn settle(&mut self, outcome: io::Result<RecvStream>) {
        let mut open = lock(&self.open);
        if !matches!(*open, Open::Waiting(_)) {
            return;
        }
        let decided = match &outcome {
            Ok(_) => Open::Opened,
            Err(err) => Open::Failed(err.kind(), err.to_string()),
        };
        let Open::Waiting(mut waiting) = std::mem::replace(&mut *open, decided) else {
            unreachable!("the open was seen waiting under this lock");
        };
        drop(open);
        if outcome.is_err() {
            waiting.reset.send_reset(h2::Reason::CANCEL);
        }
        if let Some(writer) = waiting.writer {
            writer.wake();
        }
        let _ = waiting.opened.send(outcome);
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.settle(Err(stopped()));
    }
}

impl H2Body {
    /// A CONNECT stream and the task that owns its open, to spawn, as sing-mux's h2mux runs its
    /// request (`h2mux.go:203-235`): the response must arrive before `deadline`'s timer fires and
    /// pass `check` whether or not anything reads or writes, or the stream is reset and both halves
    /// get the failure. `timed_out` runs first when it is the deadline that failed it.
    pub(crate) fn opening(
        send: SendStream<Bytes>,
        response: ResponseFuture,
        deadline: Instant,
        check: ResponseCheck,
        timed_out: impl FnOnce() + Send + 'static,
    ) -> (Self, impl Future<Output = ()> + Send + 'static) {
        let (opened, body) = oneshot::channel();
        let (abandon, abandoned) = oneshot::channel();
        let open = Arc::new(Mutex::new(Open::Waiting(Waiting {
            writer: None,
            reset: send.reset_handle(),
            opened,
        })));
        let mut owner = Owner {
            open: open.clone(),
            abandoned,
        };
        let mut stream = H2Body::new(send, Incoming::Opening(Opening(body)));
        stream.writer.opening = Some(open);
        let own = async move {
            let outcome = tokio::select! {
                biased;
                _ = &mut owner.abandoned => Err(stopped()),
                taken = by_deadline(deadline, response) => match taken {
                    Some(Ok(response)) => {
                        let (head, body) = response.into_parts();
                        check(&head).map(|()| body)
                    }
                    Some(Err(err)) => Err(h2_io_error(err)),
                    None => {
                        timed_out();
                        Err(open_timed_out("response"))
                    }
                },
            };
            owner.settle(outcome);
        };
        (stream.holding(abandon), own)
    }
}
