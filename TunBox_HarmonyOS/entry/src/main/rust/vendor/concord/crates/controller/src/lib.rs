//! The Clash REST and WebSocket API (the "external controller") for dashboards.
//! Every route calls the same `concord_api::Control` a host calls and converts
//! the answer to the JSON mihomo's controller writes; the controller keeps no
//! state beyond its listener and the sessions on it.

mod http;
mod patch;
mod routes;
mod shapes;
mod stream;
#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
mod ui;

use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControllerSettings};
use concord_common::{Guarded, Tasks};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::routes::Routes;

/// After an accept error that is not about one connection, such as running out of file
/// descriptors, the wait starts here and doubles up to the cap.
const FIRST_ACCEPT_BACKOFF: Duration = Duration::from_millis(5);
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(1);
/// Connections served at once, WebSockets included; more wait to be accepted.
const MAX_SESSIONS: usize = 256;
/// For a request's head, an idle keep-alive wait and a request's body.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves the controller wherever `Control::external_controller` says, and
/// moves it when that changes. With no address it opens nothing. Returns once `stop`
/// is cancelled and every session it served has ended.
pub async fn serve(control: Arc<Control>, stop: CancellationToken) {
    let mut settings = control.external_controller();
    loop {
        let current = settings.borrow_and_update().clone();
        if !current.address.is_empty() {
            match TcpListener::bind(listen_address(&current.address)).await {
                Ok(listener) => {
                    let tracker = TaskTracker::new();
                    let ended = stop.child_token();
                    let _ended_on_drop = ended.clone().drop_guard();
                    let sessions = Tasks::current(tracker.clone(), ended.clone());
                    let bound = (Arc::new(current), settings.clone());
                    let moved = tokio::select! {
                        never = run(control.clone(), listener, bound, sessions) => match never {},
                        changed = settings.changed() => changed.is_ok(),
                        () = stop.cancelled() => false,
                    };
                    ended.cancel();
                    tracker.close();
                    tracker.wait().await;
                    if moved {
                        continue;
                    }
                    return;
                }
                Err(err) => tracing::error!("External controller listen error: {err}"),
            }
        }
        tokio::select! {
            changed = settings.changed() => if changed.is_err() {
                return;
            },
            () = stop.cancelled() => return,
        }
    }
}

/// Go reads `:9090` as every interface.
fn listen_address(address: &str) -> String {
    if address.starts_with(':') {
        format!("0.0.0.0{address}")
    } else {
        address.to_string()
    }
}

/// Accepts until it is dropped; the sessions run on `sessions`. Each request is let in by the
/// settings in force when it arrives: none once they no longer name this listener, and
/// otherwise by their secret and origins, so a commit that replaces them has revoked the old
/// ones before it is announced.
async fn run(
    control: Arc<Control>,
    listener: TcpListener,
    (settings, in_force): (Arc<ControllerSettings>, watch::Receiver<ControllerSettings>),
    sessions: Tasks,
) -> Infallible {
    let local = listener.local_addr().ok();
    if let Some(local) = local {
        tracing::info!("RESTful API listening at: {local}");
        if settings.secret.is_empty() && !local.ip().is_loopback() {
            tracing::warn!(
                "the external controller at {local} has no secret, so anyone who can reach it controls the core"
            );
        }
    }
    let routes = Arc::new(Routes {
        ui: settings
            .external_ui
            .clone()
            .map(|dir| ui::Ui::new(dir, sessions.clone())),
        control,
        sessions: sessions.clone(),
    });
    let mut backoff = Duration::ZERO;
    let slots = Arc::new(Semaphore::new(MAX_SESSIONS));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            unreachable!("the semaphore is never closed");
        };
        let (socket, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(err) if connection_error(&err) => continue,
            Err(err) => {
                backoff = (backoff * 2).clamp(FIRST_ACCEPT_BACKOFF, MAX_ACCEPT_BACKOFF);
                tracing::warn!("external controller accept: {err}; retrying in {backoff:?}");
                tokio::time::sleep(backoff).await;
                continue;
            }
        };
        backoff = Duration::ZERO;
        let (routes, in_force, bound) = (routes.clone(), in_force.clone(), settings.clone());
        sessions.spawn(async move {
            let socket = Guarded::new(socket, Arc::new(slot));
            let service = service_fn(move |request| {
                let (routes, in_force, bound) = (routes.clone(), in_force.clone(), bound.clone());
                async move {
                    let in_force = (&*bound, &in_force);
                    Ok::<_, Infallible>(answer(&routes, in_force, request).await)
                }
            });
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(CLIENT_TIMEOUT)
                .serve_connection(TokioIo::new(socket), service)
                .with_upgrades();
            let _ = connection.await;
        });
    }
}

fn connection_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

/// `bound` is what the listener was opened for.
async fn answer(
    routes: &Routes,
    (bound, in_force): (&ControllerSettings, &watch::Receiver<ControllerSettings>),
    request: ::http::Request<hyper::body::Incoming>,
) -> ::http::Response<http::Body> {
    let method = request.method().clone();
    let headers = request.headers().clone();
    let (secret, cors) = {
        let settings = in_force.borrow();
        if settings.address != bound.address || settings.external_ui != bound.external_ui {
            return http::retired();
        }
        (settings.secret.clone(), settings.cors.clone())
    };
    let (secret, cors) = (secret.as_str(), &cors);
    if http::is_preflight(&method, &headers) {
        return http::preflight(&headers, cors);
    }
    let mut response = match &routes.ui {
        Some(ui) if ui::is_file_request(&method, request.uri()) => {
            ui.answer(request.uri().clone(), headers.clone()).await
        }
        _ if http::authorized(secret, &headers, request.uri()) => routes.handle(request).await,
        _ => http::unauthorized(),
    };
    http::cors(&headers, &method, cors, &mut response);
    response
}
