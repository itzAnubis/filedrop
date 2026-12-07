use axum::{
    extract::Request,
    http::{HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

/// Adds baseline browser security headers to every response.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; \
             script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; \
             frame-ancestors 'none'",
        ),
    );

    response
}

/// Rejects state-changing requests whose `Origin` does not match the request `Host`.
/// Requests without an `Origin` header (non-browser clients, tests) are allowed.
pub async fn same_origin(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    if matches!(method, Method::POST | Method::PUT | Method::PATCH | Method::DELETE)
        && let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
    {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        let origin_host = origin.split("://").nth(1).unwrap_or(origin);

        if host.is_empty() || !origin_host.eq_ignore_ascii_case(host) {
            return (
                StatusCode::FORBIDDEN,
                "Cross-origin request rejected",
            )
                .into_response();
        }
    }

    next.run(req).await
}
