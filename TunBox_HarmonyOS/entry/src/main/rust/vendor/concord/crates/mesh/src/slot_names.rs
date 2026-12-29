//! Asking a network about a name it holds: the one wait a DNS query and a dial share.

use std::io;
use std::sync::Arc;

use super::{HeldName, PublishedView, TailnetSlot};
use crate::tunnel::{DNS_TIMEOUT, ExchangeErr, Tunnel};

/// Why a name the network held got no answer from it.
pub(crate) enum NameErr {
    Refused,
    Withdrawn,
    Io(io::Error),
}

impl From<io::Error> for NameErr {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl TailnetSlot {
    /// Consume the first verdict even if its successor has already been published.
    pub(crate) async fn ask_name<T, F>(
        &self,
        host: &str,
        deadline: tokio::time::Instant,
        mut held: HeldName,
        mut on_wait: impl FnMut(),
        ask: impl Fn(Arc<Tunnel>, Arc<PublishedView>) -> F,
    ) -> Result<T, NameErr>
    where
        F: Future<Output = Result<T, ExchangeErr>>,
    {
        loop {
            match held {
                HeldName::Refuse => return Err(NameErr::Refused),
                HeldName::Wait(rev) => {
                    on_wait();
                    self.wait_view_after(rev, deadline).await?;
                }
                HeldName::Answer(view) => {
                    let permit = view.permit();
                    match self.ready_tunnel(permit)? {
                        Some(tunnel) => {
                            if tokio::time::Instant::now() >= deadline {
                                return Err(io::Error::from(io::ErrorKind::TimedOut).into());
                            }
                            match ask(tunnel, view).await {
                                Ok(answer) => return Ok(answer),
                                Err(ExchangeErr::StaleRev) => {
                                    self.wait_view_after(permit.rev, deadline).await?;
                                }
                                Err(ExchangeErr::Io(err)) => return Err(err.into()),
                            }
                        }
                        None => {
                            self.wait_view_after(permit.rev, deadline)
                                .await
                                .map_err(|err| match err.kind() {
                                    io::ErrorKind::TimedOut => self.not_running(),
                                    _ => err,
                                })?
                        }
                    }
                }
            }
            held = self
                .view()
                .held_name(host)
                .map_err(|_| NameErr::Withdrawn)?;
        }
    }

    pub(crate) fn answer(
        &self,
        host: &str,
        query: &[u8],
    ) -> impl Future<Output = io::Result<Vec<u8>>> {
        let held = self.view().held_name(host);
        let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
        async move {
            let result =
                match held {
                    Ok(first) => {
                        self.ask_name(
                            host,
                            deadline,
                            first,
                            || {},
                            |tunnel, view| async move {
                                tunnel.exchange_admitted(view.rev, query).await
                            },
                        )
                        .await
                    }
                    Err(_) => Err(NameErr::Withdrawn),
                };
            result.map_err(|err| match err {
                NameErr::Refused => self.refuse_error("tailnet name is currently unavailable"),
                NameErr::Withdrawn => io::Error::new(
                    io::ErrorKind::NotConnected,
                    "tailnet no longer claims this name",
                ),
                NameErr::Io(err) => err,
            })
        }
    }
}
