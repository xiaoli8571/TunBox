//! `external-ui`: a dashboard's files under `/ui/`, served without the secret as mihomo serves
//! them (`hub/route/server.go:146-153`).

use std::convert::Infallible;

use bytes::Bytes;
use concord_common::Tasks;
use concord_platform::file_server::{Body as FileServerBody, FileServer, Reply, ServedDir};
use futures_util::stream;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;

use crate::http::{Body, empty, full};

const PREFIX: &str = "/ui";

/// Every request this admits is answered without the secret, so it must never reach the routes.
/// It reads the path as sent, so no decoded or normalized spelling of an API path is admitted.
pub fn is_file_request(method: &Method, uri: &Uri) -> bool {
    method == Method::GET
        && uri
            .path()
            .strip_prefix(PREFIX)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

pub struct Ui {
    files: FileServer,
    tasks: Tasks,
}

impl Ui {
    pub fn new(dir: ServedDir, tasks: Tasks) -> Self {
        Ui {
            files: FileServer::of(dir),
            tasks,
        }
    }

    pub async fn answer(&self, uri: Uri, headers: HeaderMap) -> Response<Body> {
        let below = uri
            .path_and_query()
            .and_then(|target| target.as_str().strip_prefix(PREFIX))
            .filter(|below| below.starts_with('/'));
        let Some(below) = below else {
            return to_the_root();
        };
        let Ok(below) = below.parse::<Uri>() else {
            return empty(StatusCode::BAD_REQUEST);
        };
        let mut request = Request::new(());
        *request.uri_mut() = below;
        *request.headers_mut() = headers;
        respond(self.files.answer(&request, self.tasks.clone()).await)
    }
}

/// Go's `http.RedirectHandler("/ui/", http.StatusTemporaryRedirect)`.
fn to_the_root() -> Response<Body> {
    let mut response = Response::new(full("<a href=\"/ui/\">Temporary Redirect</a>.\n\n"));
    *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, HeaderValue::from_static("/ui/"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

fn respond(reply: Reply) -> Response<Body> {
    let body = match reply.body {
        FileServerBody::Empty => full(Bytes::new()),
        FileServerBody::Bytes(bytes) => full(bytes),
        // A file that ends or fails short of its `Content-Length` ends the stream, and hyper
        // closes the connection.
        FileServerBody::File(file) => {
            let frames = stream::unfold(file, |mut file| async move {
                let chunk = file.chunk().await.ok()??;
                Some((Ok::<_, Infallible>(Frame::data(chunk)), file))
            });
            StreamBody::new(frames).boxed_unsync()
        }
    };
    let mut response = Response::new(body);
    *response.status_mut() = reply.status;
    *response.headers_mut() = reply.headers;
    response
}
