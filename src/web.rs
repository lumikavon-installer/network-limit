use crate::{
    Action, DEFAULT_OVERRIDE_MINUTES, PORT, Reply, Request, Settings, public_ip, store::EventLevel,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, Request as HttpRequest, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{Next, from_fn},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddrV4, sync::mpsc::SyncSender};
use tokio::sync::oneshot;

pub fn router(requests: SyncSender<Request>) -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { Html(include_str!("../web/index.html")) }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../web/app.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../web/app.js"),
                )
            }),
        )
        .route("/api/status", get(status))
        .route("/api/events", get(events))
        .route("/api/settings", post(settings))
        .route("/api/override", post(open_temporarily))
        .route("/api/check", post(check))
        .layer(DefaultBodyLimit::max(2048))
        .route_layer(from_fn(validate_request))
        .with_state(requests)
}

async fn validate_request(request: HttpRequest, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if !host.is_some_and(|host| {
        host.eq_ignore_ascii_case(&format!("localhost:{PORT}"))
            || host
                .parse::<SocketAddrV4>()
                .is_ok_and(|address| address.port() == PORT)
    }) {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    if request.method() == axum::http::Method::POST {
        let origin = request
            .headers()
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok());
        if origin != host.map(|host| format!("http://{host}")).as_deref() {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"));
    response
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

type ApiResult = Result<Json<Reply>, (StatusCode, Json<ErrorBody>)>;

fn error(code: StatusCode, message: impl Into<String>) -> (StatusCode, Json<ErrorBody>) {
    (
        code,
        Json(ErrorBody {
            error: message.into(),
        }),
    )
}

async fn request(requests: SyncSender<Request>, action: Action) -> ApiResult {
    let (reply, result) = oneshot::channel();
    requests
        .try_send(Request { action, reply })
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "监测任务繁忙，请稍后重试"))?;
    result
        .await
        .map_err(|_| error(StatusCode::SERVICE_UNAVAILABLE, "监测服务不可用"))?
        .map(Json)
        .map_err(|message| error(StatusCode::UNPROCESSABLE_ENTITY, message))
}

async fn status(State(requests): State<SyncSender<Request>>) -> ApiResult {
    request(requests, Action::Status).await
}

#[derive(Deserialize)]
struct EventQuery {
    before: Option<i64>,
    level: Option<EventLevel>,
    alerts: Option<bool>,
    page: Option<u64>,
    anchor: Option<i64>,
}

async fn events(
    State(requests): State<SyncSender<Request>>,
    Query(query): Query<EventQuery>,
) -> ApiResult {
    let level = query.level.or((query.alerts == Some(true)).then_some(EventLevel::Alert));
    let action = if query.page.is_some() || query.anchor.is_some() {
        if query.before.is_some()
            || query.page == Some(0)
            || query.anchor.is_some_and(|anchor| anchor < 0)
        {
            return Err(error(StatusCode::BAD_REQUEST, "无效的事件分页参数"));
        }
        Action::EventPage {
            page: query.page.unwrap_or(1),
            anchor: query.anchor,
            level,
        }
    } else {
        Action::Events {
            before: query.before,
            level,
        }
    };
    request(requests, action).await
}

async fn settings(
    State(requests): State<SyncSender<Request>>,
    Json(settings): Json<Settings>,
) -> ApiResult {
    if settings.expected_ip.is_some_and(|ip| !public_ip(ip)) {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "请输入有效的公网 IPv4 或 IPv6 地址",
        ));
    }
    if !(10..=86400).contains(&settings.interval_seconds) {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "检测间隔须为 10 至 86400 秒",
        ));
    }
    request(requests, Action::Settings(settings)).await
}

#[derive(Deserialize)]
struct Override {
    minutes: Option<u32>,
}

async fn open_temporarily(
    State(requests): State<SyncSender<Request>>,
    Json(options): Json<Override>,
) -> ApiResult {
    let minutes = options.minutes.unwrap_or(DEFAULT_OVERRIDE_MINUTES);
    if !(1..=1440).contains(&minutes) {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "放行时长须为 1 至 1440 分钟",
        ));
    }
    request(requests, Action::Override(minutes)).await
}

async fn check(State(requests): State<SyncSender<Request>>) -> ApiResult {
    request(requests, Action::Check).await
}
