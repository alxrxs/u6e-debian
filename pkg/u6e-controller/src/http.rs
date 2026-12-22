//! The web listener (`listen_http`): the web UI, embedded in the binary, its
//! JSON API, the operator's actions (`actions`), and the WebSocket that keeps
//! the UI live.
//!
//! The UI's files are served under `/assets/<version>/`, the version a hash of
//! them all, so they can be cached for good and a new binary still reaches
//! every browser at once; the page itself is revalidated on each load, and
//! carries the operator's brand and theme, the theme's files served under
//! `/theme/` (`theme`). The WebSocket's first message names the APs it
//! watches (`{"subscribe":["ap1"]}` or `{"subscribe":"*"}`, with `"flows":true` for their clients' flows too);
//! it then gets their state as one JSON `key`, a JSON merge `patch` of what
//! changed after each update, and their new `events`. While it is open each of
//! those APs reports every 2 s, and its flows every 10 s (less often for a
//! large connection table) while the socket asks for them, which it can
//! change at any time with `{"flows":true|false}`.
//!
//! `{"spectrum":"<ap>/<radio>"}` on an open socket watches that radio's scan,
//! starting it if it is not running, and `{"spectrum":null}` stops watching;
//! it is refused unless the socket's page could act (`actions::refusal`). The
//! socket then gets the scan's state as `{"spectrum":{…}}` whenever it changes
//! and each frame as one binary message (the layout is in `spectrum`). While
//! it watches, it is pinged every second, and one silent for 3 s is dropped:
//! a page whose network went away lets its scan stop as soon as one closed.
//!
//! `GET /api/flows?ap=&client=` is the latest flows, `GET /api/flows/full?ap=`
//! asks the AP for every connection it forwards (at most every 10 s) and
//! waits for the answer. `GET /api/config` is each AP's Wi-Fi configuration
//! by hash (installed, acknowledged, sent last, drift), `GET /api/manage`
//! whether the controller signs configurations and each AP's kept images and
//! those it runs, `GET /api/rollouts` the image rollouts with their whole
//! logs (the WebSocket's view carries both, the rollouts with their last
//! lines). `GET /api/rf/plan` and `POST /api/rf/apply` are the RF
//! planner's (`rf`). `GET /api/clients/{mac}/history` is a client's
//! sessions and timeline, `GET /api/clients/{mac}/traffic` its volumes and,
//! for an admin, its destinations over the last week (`traffic`), `GET
//! /api/auth-problems`
//! the clients that failed to get on in the last day; all read only what
//! the controller holds.
//! `GET /api/services?ap=&device=` is what the APs read of mDNS (the site's
//! view, one AP's table, or one device and those it relates to), `GET
//! /api/services/see?from=&to=` whether one device's queries for what
//! another offers are answered (`services`); a service's change is an
//! event of kind `service`. `GET /api/roaming?client=` is the roams, the
//! clients sticky now and the steering, of the site or of one client
//! (`roaming`). `POST /api/aps/{ap}/speedtest` is an admin's speed test of
//! an AP to the controller (`speedtest::ap`), its progress and result in the
//! view's `speedtests`; `/api/speedtest` and its routes are a signed-in
//! viewer's test of their own device (`speedtest::client`). `GET
//! /api/mac-auth` is RADIUS's MAC authentication mapping as last read, and
//! `POST /api/clients/{mac}/vlan` an admin's change of one device's entry
//! (`macauth`). `POST /api/clients/{mac}/measure` is an admin's 802.11k
//! measurement of a client, what it hears or how it hears its AP
//! (`measure`), its progress and report in the view's `measurements`, which
//! only admins are sent.
//!
//! A connection whose writes make no progress for 30 s is ended (`stall`).
//!
//! The listener is reached only through the reverse proxy that signs users
//! in, which names the user in `X-Forwarded-Preferred-Username` and their
//! groups in `X-Auth-Request-Groups`.

use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::extract::{Path, Query, State as Ext};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::{interval, timeout};
use u6e_proto::mac;

use crate::actions::{self, Access, Via, Web};
use crate::services;
use crate::spectrum::{self, Watching};
use crate::state::{Change, Full, ROLLOUT_LOG_CAP, Shared, Unsent, WatchGuard};
use crate::view;
use crate::{captures, limits, macauth, measure, names, rf, sessions, speedtest, theme, traffic};

/// How long a new WebSocket may take to say what it watches.
const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(10);
/// A subscription is a list of AP names; nothing a client sends is larger.
const MAX_MESSAGE: usize = 4096;
/// While a socket watches a scan: how often it is pinged (a browser answers
/// by itself), and how long it may stay silent before it counts as gone.
const SCAN_PING: Duration = Duration::from_secs(1);
const SCAN_SILENCE: Duration = Duration::from_secs(3);

const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const SVG: &str = "image/svg+xml";

/// The page allows only its own files and its own WebSocket (and the
/// stylesheet's inline `data:` images), a theme's fonts among them.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                   font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; \
                   frame-ancestors 'none'";

/// One embedded file of the UI.
struct Asset {
    path: &'static str,
    kind: &'static str,
    body: &'static [u8],
}

macro_rules! asset {
    ($path:literal, $kind:expr) => {
        Asset {
            path: $path,
            kind: $kind,
            body: include_bytes!(concat!("../ui/", $path)),
        }
    };
}

const FILES: [Asset; 23] = [
    asset!("app.js", JS),
    asset!("charts.js", JS),
    asset!("theme.js", JS),
    asset!("util.js", JS),
    asset!("views/auth.js", JS),
    asset!("views/client.js", JS),
    asset!("views/clients.js", JS),
    asset!("views/config.js", JS),
    asset!("views/devices.js", JS),
    asset!("views/events.js", JS),
    asset!("views/experience.js", JS),
    asset!("views/flows.js", JS),
    asset!("views/history.js", JS),
    asset!("views/rfplan.js", JS),
    asset!("views/roaming.js", JS),
    asset!("views/services.js", JS),
    asset!("views/spectrum.js", JS),
    asset!("views/speedtest.js", JS),
    asset!("views/tools.js", JS),
    asset!("views/traffic.js", JS),
    asset!("views/vlans.js", JS),
    asset!("style.css", CSS),
    asset!("icon.svg", SVG),
];

const INDEX: &str = include_str!("../ui/index.html");

/// The files with their entity tags, the version they make up, and the page
/// pointing at that version (its brand and theme still to fill in).
struct Ui {
    version: String,
    files: Vec<(&'static Asset, String)>,
    index: String,
}

/// A strong entity tag of `body`: its hash, which is all a cache needs to
/// tell two versions apart.
pub(crate) fn tag(body: &[u8]) -> String {
    let mut h = DefaultHasher::new();
    h.write(body);
    format!("\"{:016x}\"", h.finish())
}

static UI: LazyLock<Ui> = LazyLock::new(|| {
    let files: Vec<_> = FILES.iter().map(|a| (a, tag(a.body))).collect();
    let all: String = files.iter().map(|(_, t)| t.as_str()).collect();
    let version = tag(all.as_bytes()).trim_matches('"')[..12].to_owned();
    let index = INDEX.replace("{{assets}}", &format!("/assets/{version}"));
    Ui {
        version,
        files,
        index,
    }
});

/// The page as this listener serves it, with its entity tag.
struct Page {
    html: String,
    tag: String,
}

/// The web listener's routes.
pub fn router(state: Shared, access: Access) -> Router {
    let html = theme::page(&UI.index, &access.ui);
    let page = Arc::new(Page {
        tag: tag(html.as_bytes()),
        html,
    });
    let dir: Option<Arc<std::path::Path>> = access.ui.theme.as_deref().map(Arc::from);
    Router::new()
        .route(
            "/",
            get(move |req: HeaderMap| index(Arc::clone(&page), req)),
        )
        .route("/assets/{*path}", get(asset))
        .route(
            "/theme/{*path}",
            get(move |Path(path): Path<String>, req: HeaderMap| {
                let dir = dir.clone();
                async move { theme::file(dir.as_deref(), &path, &req).await }
            }),
        )
        .route("/api/aps", get(api_aps))
        .route("/api/clients", get(api_clients))
        .route("/api/events", get(api_events))
        .route("/api/flows", get(api_flows))
        .route("/api/flows/full", get(api_flows_full))
        .route("/api/me", get(actions::me))
        .route("/api/clients/{mac}/history", get(api_history))
        .route("/api/clients/{mac}/traffic", get(api_traffic))
        .route("/api/auth-problems", get(api_auth_problems))
        .route("/api/services", get(api_services))
        .route("/api/services/see", get(api_services_see))
        .route("/api/roaming", get(api_roaming))
        .route("/api/clients/{mac}/kick", post(actions::kick))
        .route("/api/clients/{mac}/block", post(actions::block))
        .route("/api/clients/{mac}/unblock", post(actions::unblock))
        .route("/api/clients/{mac}/steer", post(actions::steer))
        .route("/api/clients/{mac}/limit", post(limits::set_client))
        .route("/api/ssids/limit", post(limits::set_ssid))
        .route("/api/limits", get(api_limits))
        .route("/api/clients/{mac}/capture", post(captures::start))
        .route("/api/clients/{mac}/measure", post(measure::start))
        .route("/api/captures/{id}/stop", post(captures::stop))
        .route("/api/captures/{id}/file", get(captures::file))
        .route("/api/config", get(api_config))
        .route("/api/manage", get(api_manage))
        .route("/api/rollouts", get(api_rollouts))
        .route("/api/aps/{ap}/upgrade", post(actions::upgrade))
        .route("/api/aps/{ap}/speedtest", post(speedtest::ap::start))
        .route(
            "/api/speedtest",
            get(speedtest::client::list).post(speedtest::client::start),
        )
        .route("/api/speedtest/{id}/down", get(speedtest::client::down))
        .route("/api/speedtest/{id}/up", post(speedtest::client::up))
        .route("/api/speedtest/{id}/done", post(speedtest::client::done))
        .route("/api/mac-auth", get(macauth::get))
        .route("/api/clients/{mac}/vlan", post(macauth::change))
        .route("/api/rf/plan", get(rf::get_plan))
        .route("/api/rf/apply", post(rf::apply))
        .route("/ws", get(ws))
        .with_state(Web { state, access })
}

/// `body` as `kind`, or 304 when the client holds `etag` already.
pub(crate) fn cached(
    req: &HeaderMap,
    kind: &'static str,
    body: impl IntoResponse,
    etag: &str,
    cache: &'static str,
) -> Response {
    let fresh = req
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag));
    let mut resp = if fresh {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        ([(header::CONTENT_TYPE, kind)], body).into_response()
    };
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if let Ok(v) = HeaderValue::from_str(etag) {
        h.insert(header::ETAG, v);
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn index(page: Arc<Page>, req: HeaderMap) -> Response {
    let mut resp = cached(&req, HTML, page.html.clone(), &page.tag, "no-cache");
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    resp
}

/// A file under the current version is cached for good; one named without a
/// version is revalidated, and a version other than the current one is gone.
async fn asset(Path(path): Path<String>, req: HeaderMap) -> Response {
    let ui = &*UI;
    let (name, cache) = match path.split_once('/') {
        Some((v, rest)) if v == ui.version => (rest, "public, max-age=31536000, immutable"),
        _ => (path.as_str(), "no-cache"),
    };
    match ui.files.iter().find(|(a, _)| a.path == name) {
        Some((a, etag)) => cached(&req, a.kind, a.body, etag, cache),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(crate) fn json_response(v: &Value) -> Response {
    let headers = [
        (header::CONTENT_TYPE, "application/json"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (headers, v.to_string()).into_response()
}

async fn api_limits(Ext(state): Ext<Shared>) -> Response {
    json_response(&limits::view(&state.read()))
}

async fn api_aps(Ext(state): Ext<Shared>) -> Response {
    json_response(&view::aps(&state.read(), |_| true))
}

async fn api_clients(Ext(state): Ext<Shared>) -> Response {
    json_response(&view::clients(&state.read(), |_| true))
}

async fn api_config(Ext(state): Ext<Shared>) -> Response {
    json_response(&view::config(&state.read()))
}

async fn api_manage(Ext(state): Ext<Shared>) -> Response {
    json_response(&view::manage(&state.read()))
}

async fn api_rollouts(Ext(state): Ext<Shared>) -> Response {
    json_response(&view::rollouts(&state.read(), ROLLOUT_LOG_CAP))
}

async fn api_history(
    Ext(state): Ext<Shared>,
    Ext(access): Ext<Access>,
    Path(m): Path<String>,
    req: HeaderMap,
) -> Response {
    let admin = actions::is_admin(&req, &access.admin_group);
    match mac::parse_station(&m) {
        Some(m) => json_response(&view::history(&state.read(), &m, admin)),
        None => error(StatusCode::BAD_REQUEST, NOT_A_STATION),
    }
}

/// A client's traffic, its destinations an admin's alone; those shown that
/// have no name yet are looked up, for the page's next read.
async fn api_traffic(Ext(web): Ext<Web>, Path(m): Path<String>, req: HeaderMap) -> Response {
    let Some(m) = mac::parse_station(&m) else {
        return error(StatusCode::BAD_REQUEST, NOT_A_STATION);
    };
    let admin = actions::is_admin(&req, &web.access.admin_group);
    let (view, due) = {
        let mut s = web.state.write();
        let now = sessions::unix_ms(std::time::SystemTime::now());
        let view = traffic::view(&s.traffic, &m, now, &*s, admin);
        let shown = if admin {
            traffic::shown(&s.traffic, &m, now)
        } else {
            Vec::new()
        };
        (view, s.shown_due(shown, Instant::now()))
    };
    names::look_up(&web.state, &web.access.lookups, due);
    json_response(&view)
}

async fn api_auth_problems(Ext(state): Ext<Shared>) -> Response {
    let now = sessions::unix_ms(std::time::SystemTime::now());
    json_response(&view::auth_problems(&state.read(), now))
}

#[derive(Deserialize)]
struct ServicesQuery {
    ap: Option<String>,
    device: Option<String>,
}

async fn api_services(Ext(state): Ext<Shared>, Query(q): Query<ServicesQuery>) -> Response {
    let device = match asked(q.device.as_deref()) {
        Ok(m) => m,
        Err(why) => return error(StatusCode::BAD_REQUEST, why),
    };
    let now = sessions::unix_ms(std::time::SystemTime::now());
    let s = state.read();
    json_response(&services::view(
        &s.services,
        q.ap.as_deref(),
        device,
        &*s,
        now,
    ))
}

#[derive(Deserialize)]
struct RoamingQuery {
    client: Option<String>,
}

async fn api_roaming(Ext(state): Ext<Shared>, Query(q): Query<RoamingQuery>) -> Response {
    let client = match asked(q.client.as_deref()) {
        Ok(m) => m,
        Err(why) => return error(StatusCode::BAD_REQUEST, why),
    };
    let now = sessions::unix_ms(std::time::SystemTime::now());
    let s = state.read();
    let name = |m: &[u8; 6]| s.identity(m).name().map(str::to_owned);
    json_response(&s.roaming.view(client, now, name))
}

#[derive(Deserialize)]
struct SeeQuery {
    from: String,
    to: String,
}

async fn api_services_see(Ext(state): Ext<Shared>, Query(q): Query<SeeQuery>) -> Response {
    let (Some(from), Some(to)) = (mac::parse_station(&q.from), mac::parse_station(&q.to)) else {
        return error(StatusCode::BAD_REQUEST, NOT_A_STATION);
    };
    let now = sessions::unix_ms(std::time::SystemTime::now());
    json_response(&services::see_view(&state.read().services, from, to, now))
}

#[derive(Deserialize)]
struct EventsQuery {
    ap: Option<String>,
}

async fn api_events(
    Ext(state): Ext<Shared>,
    Ext(access): Ext<Access>,
    Query(q): Query<EventsQuery>,
    req: HeaderMap,
) -> Response {
    let admin = actions::is_admin(&req, &access.admin_group);
    let events = view::events(&state.read(), q.ap.as_deref(), admin);
    json_response(&Value::Array(events))
}

#[derive(Deserialize)]
struct FlowsQuery {
    ap: Option<String>,
    client: Option<String>,
}

/// Why a request that names a client by no client's address is refused.
pub(crate) const NOT_A_STATION: &str = "not a station's MAC";

/// The client a query names, if it names one.
fn asked(m: Option<&str>) -> Result<Option<[u8; 6]>, &'static str> {
    m.map(|m| mac::parse_station(m).ok_or(NOT_A_STATION))
        .transpose()
}

/// An API error: `{"error": why}`.
pub(crate) fn error(status: StatusCode, why: &str) -> Response {
    (status, json_response(&json!({ "error": why }))).into_response()
}

/// The answer to a request whose AP was not sent it.
pub(crate) fn unsent(why: Unsent) -> Response {
    error(unsent_status(why), why.why())
}

pub(crate) fn unsent_status(why: Unsent) -> StatusCode {
    match why {
        Unsent::NotConnected => StatusCode::BAD_GATEWAY,
        Unsent::Behind => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn api_flows(Ext(state): Ext<Shared>, Query(q): Query<FlowsQuery>) -> Response {
    let client = match asked(q.client.as_deref()) {
        Ok(m) => m,
        Err(why) => return error(StatusCode::BAD_REQUEST, why),
    };
    let wanted = |ap: &str| q.ap.as_deref().is_none_or(|a| a == ap);
    json_response(&view::flows(&state.read(), wanted, client))
}

#[derive(Deserialize)]
struct FullQuery {
    ap: String,
}

/// Every connection the AP forwards, from the agent's answer to a request:
/// in the shape of `/api/flows`, and never kept. Requests while one is out
/// share its answer; the AP is asked at most once per `FULL_INTERVAL` (429).
async fn api_flows_full(Ext(web): Ext<Web>, Query(q): Query<FullQuery>) -> Response {
    let asked = web
        .state
        .write()
        .want_full(&q.ap, std::time::Instant::now());
    let answer = match asked {
        Ok(answer) => answer,
        Err(Full::Unsent(Unsent::NotConnected)) => {
            return error(StatusCode::NOT_FOUND, "not a connected AP");
        }
        Err(Full::Unsent(why)) => return unsent(why),
        Err(Full::TooSoon(left)) => {
            let wait = left.as_secs() + 1;
            let mut resp = error(
                StatusCode::TOO_MANY_REQUESTS,
                "the AP was asked moments ago",
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(wait));
            return resp;
        }
    };
    match timeout(web.access.timeout, answer).await {
        Ok(Ok(flows)) => {
            let state = web.state.read();
            let one = view::flows_of(&state, &flows, std::time::SystemTime::now(), None);
            json_response(&json!({ q.ap: one }))
        }
        Ok(Err(_)) => error(StatusCode::BAD_GATEWAY, "the AP went away"),
        Err(_) => error(StatusCode::GATEWAY_TIMEOUT, "no answer from the AP"),
    }
}

/// Whether a browser's request comes from a page of this site: another site's
/// page could otherwise read the state with the user's sign-in.
fn same_origin(req: &HeaderMap) -> bool {
    let Some(origin) = req.get(header::ORIGIN) else {
        return true;
    };
    let host = req.get(header::HOST).and_then(|h| h.to_str().ok());
    let origin_host = origin
        .to_str()
        .ok()
        .and_then(|o| o.split_once("://"))
        .map(|(_, h)| h);
    host.is_some() && origin_host == host
}

async fn ws(Ext(web): Ext<Web>, req: HeaderMap, upgrade: WebSocketUpgrade) -> Response {
    if !same_origin(&req) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let user = actions::user(&req);
    let admin = actions::is_admin(&req, &web.access.admin_group);
    let session = web.access.ui_session;
    let scans = Gate {
        req,
        access: web.access,
    };
    upgrade
        .max_message_size(MAX_MESSAGE)
        .on_upgrade(move |socket| live(socket, web.state, user, admin, session, scans))
}

/// Whether a socket may start scans: the headers of its handshake, judged as
/// an action's are, each time it asks for one.
struct Gate {
    req: HeaderMap,
    access: Access,
}

impl Gate {
    fn refusal(&self, key: &str) -> Option<&'static str> {
        let what = format!("spectrum {key}");
        actions::refusal(&self.req, &self.access, Via::WebSocket, &what)
    }
}

#[derive(Deserialize)]
struct Subscribe {
    subscribe: Aps,
    /// The APs' clients' flows too.
    #[serde(default)]
    flows: bool,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Aps {
    Named(Vec<String>),
    /// `"*"`: every AP.
    All(String),
}

/// The configured APs the socket's first message asks for, and whether
/// their flows too.
async fn subscription(ws: &mut WebSocket, state: &Shared) -> Option<(Vec<String>, bool)> {
    let msg = timeout(SUBSCRIBE_TIMEOUT, ws.recv()).await.ok()??.ok()?;
    let Message::Text(text) = msg else {
        return None;
    };
    let sub: Subscribe = serde_json::from_str(&text).ok()?;
    let state = state.read();
    let names = state.aps().map(|(n, _)| n.to_owned());
    let aps = match sub.subscribe {
        Aps::All(all) if all == "*" => names.collect(),
        Aps::All(_) => return None,
        Aps::Named(wanted) => names.filter(|n| wanted.contains(n)).collect(),
    };
    Some((aps, sub.flows))
}

/// What a socket says after its subscription: whether it shows the flows,
/// or which radio's scan it watches, if any.
#[derive(Deserialize)]
enum Ask {
    #[serde(rename = "flows")]
    Flows(bool),
    #[serde(rename = "spectrum")]
    Spectrum(Option<String>),
}

async fn send(ws: &mut WebSocket, msg: &Value) -> Result<(), axum::Error> {
    ws.send(Message::Text(msg.to_string().into())).await
}

/// Sends what changed from `sent` to `next`, if anything did; `next` is then
/// what the socket holds.
async fn patch(ws: &mut WebSocket, sent: &mut Value, next: Value) -> Result<(), axum::Error> {
    if let Some(p) = view::diff(sent, &next) {
        send(ws, &json!({ "patch": p })).await?;
        *sent = next;
    }
    Ok(())
}

/// The next frame of the scan watched, if one is.
async fn next_frame(scan: &mut Option<Watching>) -> Result<axum::body::Bytes, RecvError> {
    match scan {
        Some(w) => w.frames.recv().await,
        None => std::future::pending().await,
    }
}

/// The state of the scan `key` names, with why it is not watched if it is not.
fn scan_state(state: &Shared, key: &str, refused: Option<&str>) -> Value {
    let mut v = match spectrum::parse(key) {
        Some((ap, radio)) => view::spectrum(&state.read(), ap, radio),
        None => json!({ "key": key }),
    };
    if let Some(why) = refused {
        v["error"] = why.into();
    }
    json!({ "spectrum": v })
}

/// Serves one WebSocket until either end closes it, or for `session` at
/// most: the page then connects again, so its user's groups (`admin`, as
/// its handshake named them, which alone are sent the captures) are judged
/// again.
async fn live(
    mut ws: WebSocket,
    state: Shared,
    user: Option<String>,
    admin: bool,
    session: Duration,
    scans: Gate,
) {
    let Some((names, mut flows)) = subscription(&mut ws, &state).await else {
        return;
    };
    let wanted = |ap: &str| names.iter().any(|n| n == ap);
    // Held until the socket ends: the watchers are what set the 2 s tick.
    let _watching: Vec<WatchGuard> = names.iter().filter_map(|n| state.watch(n)).collect();
    // Held while it shows the flows: they set the 10 s flow cadence.
    let watch_flows = |on: bool| -> Vec<WatchGuard> {
        let names = names.iter().filter(|_| on);
        names.filter_map(|n| state.watch_flows(n)).collect()
    };
    let mut _watching_flows = watch_flows(flows);
    // The scan the socket watches, and when the socket was last heard from.
    let mut scan: Option<Watching> = None;
    let mut heard = Instant::now();
    let mut ping = interval(SCAN_PING);
    // Subscribed first, so nothing between the key and the first patch is lost.
    let mut changes = state.read().subscribe();
    let mut sent = view::view(&state.read(), wanted, flows, admin);
    if send(&mut ws, &json!({ "key": sent, "user": user }))
        .await
        .is_err()
    {
        return;
    }
    let ends = tokio::time::sleep(session);
    tokio::pin!(ends);
    loop {
        let change = tokio::select! {
            () = &mut ends => {
                let bye = CloseFrame {
                    code: close_code::AWAY,
                    reason: "its session is up; connect again".into(),
                };
                let _ = ws.send(Message::Close(Some(bye))).await;
                return;
            }
            c = changes.recv() => c,
            m = ws.recv() => {
                let text = match m {
                    Some(Ok(Message::Text(text))) => text,
                    // A pong, most likely: the page is still there.
                    Some(Ok(_)) => {
                        heard = Instant::now();
                        continue;
                    }
                    _ => return,
                };
                heard = Instant::now();
                let out = match serde_json::from_str::<Ask>(&text) {
                    Ok(Ask::Flows(show)) if show != flows => {
                        flows = show;
                        _watching_flows = watch_flows(flows);
                        // The flows come, or go, with this patch.
                        let next = view::view(&state.read(), wanted, flows, admin);
                        if patch(&mut ws, &mut sent, next).await.is_err() {
                            return;
                        }
                        None
                    }
                    Ok(Ask::Spectrum(Some(key))) => {
                        let watched = match (scans.refusal(&key), spectrum::parse(&key)) {
                            (Some(why), _) => Err(why),
                            (None, None) => Err("not a radio that scans"),
                            (None, Some((ap, radio))) => state.watch_spectrum(ap, radio),
                        };
                        let refused = watched.as_ref().err().copied();
                        // The new watch is taken before the old one goes, so
                        // a scan asked for again does not start to linger.
                        scan = watched.ok();
                        Some(scan_state(&state, &key, refused))
                    }
                    Ok(Ask::Spectrum(None)) => {
                        scan = None;
                        None
                    }
                    // Anything else a client says means nothing yet.
                    _ => None,
                };
                if let Some(msg) = out
                    && send(&mut ws, &msg).await.is_err()
                {
                    return;
                }
                continue;
            }
            f = next_frame(&mut scan) => {
                let frame = match f {
                    Ok(frame) => frame,
                    // Behind: the next frame is the newest.
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return,
                };
                match timeout(SCAN_SILENCE, ws.send(Message::Binary(frame))).await {
                    Ok(Ok(())) => continue,
                    Ok(Err(_)) => return,
                    // Not reading: gone since it was last heard.
                    Err(_) => {
                        if let Some(w) = scan.take() {
                            w.gone_since(heard);
                        }
                        return;
                    }
                }
            }
            _ = ping.tick(), if scan.is_some() => {
                if heard.elapsed() > SCAN_SILENCE {
                    if let Some(w) = scan.take() {
                        w.gone_since(heard);
                    }
                    return;
                }
                if ws.send(Message::Ping(Default::default())).await.is_err() {
                    return;
                }
                continue;
            }
        };
        let (relevant, out) = match change {
            Ok(Change::Event(ap, ev)) if wanted(&ap) => {
                let s = state.read();
                let ev = s.ap(&ap).and_then(|a| view::event(&s, &ap, a, &ev));
                (true, ev.map(|e| json!({ "events": [e] })))
            }
            Ok(Change::Up(ap) | Change::Down(ap) | Change::Snapshot(ap) | Change::Bindings(ap)) => {
                (wanted(&ap), None)
            }
            Ok(Change::Flows(ap)) => (flows && wanted(&ap), None),
            Ok(
                Change::Names
                | Change::Deploy
                | Change::Limits
                | Change::SpeedTests
                | Change::Presence
                | Change::MacAuth,
            ) => (true, None),
            Ok(Change::Captures | Change::Measurements) => (admin, None),
            // A block or an unblock changes the list of clients blocked.
            Ok(Change::Action(a)) if a.ap.as_deref().is_none_or(wanted) => {
                (true, Some(json!({ "events": [view::action(&a, admin)] })))
            }
            Ok(Change::Spectrum(ap, radio))
                if scan
                    .as_ref()
                    .is_some_and(|w| w.ap == ap && w.radio == radio) =>
            {
                let key = format!("{ap}/{radio}");
                (false, Some(scan_state(&state, &key, None)))
            }
            Ok(Change::Service(e)) if wanted(&e.ap) => {
                (false, Some(json!({ "events": [services::event_json(&e)] })))
            }
            Ok(
                Change::Event(..) | Change::Action(_) | Change::Spectrum(..) | Change::Service(_),
            ) => (false, None),
            // Too slow to keep up: the state is whole again with the next
            // patch, the events missed are told of.
            Err(RecvError::Lagged(_)) => (true, Some(json!({ "lost": true }))),
            Err(RecvError::Closed) => return,
        };
        if let Some(msg) = out
            && send(&mut ws, &msg).await.is_err()
        {
            return;
        }
        if !relevant {
            continue;
        }
        let next = view::view(&state.read(), wanted, flows, admin);
        if patch(&mut ws, &mut sent, next).await.is_err() {
            return;
        }
    }
}
