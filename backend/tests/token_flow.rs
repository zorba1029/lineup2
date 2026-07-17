//! M7 토큰 수명주기 통합 테스트 — rotation / 재사용 감지.
mod common;

use axum::http::{Method, StatusCode};
use common::{call_full, set_cookie_value, signup_with_cookie, test_app};
use sqlx::MySqlPool;

#[sqlx::test(migrations = "./migrations")]
async fn refresh_rotates_cookie_and_returns_new_access(pool: MySqlPool) {
    let app = test_app(pool).await;
    let (access0, cookie0) = signup_with_cookie(&app, "rot", "101호").await;

    let (status, headers, body) =
        call_full(&app, Method::POST, "/api/v1/auth/refresh", None, Some(&cookie0), None).await;
    assert_eq!(status, StatusCode::OK, "refresh failed: {body}");
    let access1 = body["accessToken"].as_str().unwrap();
    assert_ne!(access0, access1);
    let cookie1 = set_cookie_value(&headers).expect("rotation Set-Cookie 없음");
    assert_ne!(cookie0, cookie1, "refresh 쿠키가 회전되지 않음");

    // 새 access로 보호 API 접근 가능
    let (s, _, _) = call_full(&app, Method::GET, "/api/v1/auth/me", Some(access1), None, None).await;
    assert_eq!(s, StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn reused_refresh_kills_whole_session_family(pool: MySqlPool) {
    let app = test_app(pool).await;
    let (_a, cookie0) = signup_with_cookie(&app, "thief", "201호").await;

    // 정상 rotation → cookie1
    let (_, headers, _) =
        call_full(&app, Method::POST, "/api/v1/auth/refresh", None, Some(&cookie0), None).await;
    let cookie1 = set_cookie_value(&headers).unwrap();

    // 옛 cookie0 재사용 → 401 token_reuse_detected
    let (s, _, body) =
        call_full(&app, Method::POST, "/api/v1/auth/refresh", None, Some(&cookie0), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "token_reuse_detected");

    // family 전체 폐기 — 최신 cookie1도 이제 거부
    let (s, _, body) =
        call_full(&app, Method::POST, "/api/v1/auth/refresh", None, Some(&cookie1), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "family가 폐기되지 않음: {body}");
}

#[sqlx::test(migrations = "./migrations")]
async fn refresh_without_cookie_is_401(pool: MySqlPool) {
    let app = test_app(pool).await;
    let (s, _, _) = call_full(&app, Method::POST, "/api/v1/auth/refresh", None, None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrations = "./migrations")]
async fn logout_invalidates_refresh_and_access(pool: MySqlPool) {
    let app = test_app(pool).await;
    let (access, cookie) = signup_with_cookie(&app, "bye", "301호").await;

    // 로그아웃 (쿠키 + access 헤더)
    let (s, headers, _) =
        call_full(&app, Method::POST, "/api/v1/auth/logout", Some(&access), Some(&cookie), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let removal = set_cookie_value(&headers).expect("removal Set-Cookie 없음");
    assert_eq!(removal, "refresh_token=");

    // refresh 재사용 → 401
    let (s, _, _) = call_full(&app, Method::POST, "/api/v1/auth/refresh", None, Some(&cookie), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // 폐기된 access로 보호 API → 401 (denylist)
    let (s, _, _) = call_full(&app, Method::GET, "/api/v1/auth/me", Some(&access), None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}
