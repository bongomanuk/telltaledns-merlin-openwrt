//! REQ: API-004, API-003 (ADR-034) — an account made by a provider sign-in has no local password
//! or two-factor sign-in of its own: its password and second factor are managed at the provider.
//! The account calls that would set, check or change them say so (409) before anything is checked
//! or changed, an administrator's request for a local password or HTTP Basic on such an account
//! says so too, and a local account is untouched by all of it. The provider account here is made
//! by the whole sign-in flow against the fake provider of `flow_tests`.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::*;

/// Unix time now (the routes read the real clock).
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A session of `username` made directly: its cookie and the CSRF token its changes need.
fn session_of(h: &Harness, username: &str) -> (String, String) {
    let user = h.auth.state().user_by_name(username).unwrap().unwrap();
    let s = h
        .auth
        .start_session(&user, "127.0.0.1".parse().unwrap(), unix_now())
        .unwrap();
    (
        format!("{}={}", crate::auth::routes::COOKIE, s.cookie),
        s.csrf,
    )
}

/// One call as `who`; a `null` body is sent as no body.
async fn call(
    h: &Harness,
    who: &(String, String),
    method: &str,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("cookie", &who.0)
        .header("x-csrf-token", &who.1)
        .header("content-type", "application/json");
    let req = if body.is_null() {
        req.body(Body::empty())
    } else {
        req.body(Body::from(body.to_string()))
    };
    answer(&h.app, req.unwrap()).await
}

/// The harness with the provider account `ana` (a viewer) made by signing in with the provider.
async fn with_provider_account() -> Harness {
    let h = harness(Settings::default());
    let r = sign_in(&h, "sub-1", "ana", &["family"], false).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    let u = h.auth.state().user_by_name("ana").unwrap().unwrap();
    assert_eq!(u.oidc_provider.as_deref(), Some("fake"));
    h
}

const NEW_PASSWORD: &str = "a brand new password";

#[tokio::test]
async fn api_004_me_includes_oidc_provider() {
    let h = with_provider_account().await;
    let (ana, root) = (session_of(&h, "ana"), session_of(&h, "root"));
    for (who, name, provider) in [(&ana, "ana", Some("fake")), (&root, "root", None)] {
        // The page's answer about who is signed in, and the one to ask for oneself.
        for uri in ["/api/v1/auth/status", "/api/v1/auth/me"] {
            let (s, v) = call(&h, who, "GET", uri, Value::Null).await;
            assert_eq!(s, StatusCode::OK, "{uri}: {v}");
            let me = if uri.ends_with("status") {
                &v["user"]
            } else {
                &v
            };
            assert_eq!(me["username"], name, "{uri}: {v}");
            assert_eq!(
                me.get("oidcProvider").and_then(Value::as_str),
                provider,
                "{uri}: {v}"
            );
            if provider.is_none() {
                assert!(
                    !me.as_object().unwrap().contains_key("oidcProvider"),
                    "a local account has no such key: {uri}: {v}"
                );
            }
        }
    }
}

#[tokio::test]
async fn api_004_oidc_user_cannot_change_password_or_totp() {
    let h = with_provider_account().await;
    let ana = session_of(&h, "ana");
    let before = h.auth.state().user_by_name("ana").unwrap().unwrap();

    let (s, v) = call(
        &h,
        &ana,
        "POST",
        "/api/v1/auth/password",
        json!({"currentPassword": "anything at all", "newPassword": NEW_PASSWORD}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "conflict", "{v}");
    let detail = v["detail"].as_str().unwrap();
    assert!(
        detail.contains("signs in with fake") && detail.contains("managed there"),
        "{v}"
    );
    assert!(v["hint"].as_str().is_some_and(|h| !h.is_empty()), "{v}");
    // A new password that is too short is answered the same way, not as a bad value.
    let (s, v) = call(
        &h,
        &ana,
        "POST",
        "/api/v1/auth/password",
        json!({"currentPassword": "anything at all", "newPassword": "short"}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["code"], "conflict", "{v}");

    for (path, body) in [
        ("/api/v1/auth/totp/setup", Value::Null),
        ("/api/v1/auth/totp/enable", json!({"code": "123456"})),
        ("/api/v1/auth/totp/disable", json!({"password": "anything"})),
    ] {
        let (s, v) = call(&h, &ana, "POST", path, body).await;
        assert_eq!(s, StatusCode::CONFLICT, "{path}: {v}");
        assert_eq!(v["code"], "conflict", "{path}: {v}");
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("signs in with fake")),
            "{path}: {v}"
        );
    }

    // Nothing was started or changed, and the session is still good.
    let after = h.auth.state().user_by_name("ana").unwrap().unwrap();
    assert_eq!(after.password_hash, before.password_hash);
    assert_eq!(after.password_hash, telltale_store::state::NO_PASSWORD);
    assert!(!after.totp_enabled && after.totp_secret.is_none());
    let (s, _) = call(&h, &ana, "GET", "/api/v1/auth/me", Value::Null).await;
    assert_eq!(s, StatusCode::OK);
}

/// A two-factor secret that is already stored for such an account: the account's own calls
/// neither turn it on (with a right or a wrong code) nor off, and are not counted as failed
/// sign-ins.
#[tokio::test]
async fn api_004_a_stored_two_factor_secret_is_not_turned_on_or_off_by_the_account() {
    let h = with_provider_account().await;
    let ana = session_of(&h, "ana");
    let id = h.auth.state().user_by_name("ana").unwrap().unwrap().id;

    // With a secret already stored and not yet turned on, a right code and a wrong one are both
    // answered 409: it does not turn two-factor on, and a wrong code is not counted as a failed
    // sign-in (the refusal comes before the secret is read).
    let secret = crate::auth::crypto::new_totp_secret();
    h.auth.state().set_totp(id, Some(&secret), false).unwrap();
    let right = code_now(&secret);
    let wrong = format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000);
    for code in [right, wrong] {
        let (s, v) = call(
            &h,
            &ana,
            "POST",
            "/api/v1/auth/totp/enable",
            json!({ "code": code }),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{code}: {v}");
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("signs in with fake")),
            "{code}: {v}"
        );
        assert!(
            !h.auth
                .state()
                .user_by_name("ana")
                .unwrap()
                .unwrap()
                .totp_enabled,
            "{code}"
        );
    }
    assert!(
        !h.auth.failures.lock().unwrap().contains_key("u:ana"),
        "no failed sign-in was counted"
    );

    // The account's own call does not turn two-factor off either: an administrator clears it
    // (see the admin test).
    h.auth.state().set_totp(id, Some(&secret), true).unwrap();
    let (s, v) = call(
        &h,
        &ana,
        "POST",
        "/api/v1/auth/totp/disable",
        json!({"password": "anything"}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        h.auth
            .state()
            .user_by_name("ana")
            .unwrap()
            .unwrap()
            .totp_enabled
    );
}

#[tokio::test]
async fn api_004_a_refused_password_change_does_not_raise_the_lockout_counter() {
    let h = with_provider_account().await;
    h.auth
        .create_user("vic", "a viewer password", Role::Viewer, false, 1)
        .unwrap();
    let ana = session_of(&h, "ana");
    let tries = crate::auth::FREE_ATTEMPTS + 3;
    for i in 0..tries {
        let (s, v) = call(
            &h,
            &ana,
            "POST",
            "/api/v1/auth/password",
            json!({"currentPassword": "anything at all", "newPassword": NEW_PASSWORD}),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "try {i}: {v}");
    }
    assert_eq!(h.auth.locked("u:ana", unix_now()), None, "not locked");
    assert!(
        !h.auth.failures.lock().unwrap().contains_key("u:ana"),
        "no failed sign-in was counted"
    );

    // The same calls on a local account do count (so the check above can fail).
    let vic = session_of(&h, "vic");
    for i in 0..=crate::auth::FREE_ATTEMPTS {
        let (s, v) = call(
            &h,
            &vic,
            "POST",
            "/api/v1/auth/password",
            json!({"currentPassword": "not the password", "newPassword": NEW_PASSWORD}),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "try {i}: {v}");
    }
    assert!(h.auth.locked("u:vic", unix_now()).is_some(), "locked");
}

#[tokio::test]
async fn api_004_admin_cannot_set_password_or_basic_on_oidc_user() {
    let h = with_provider_account().await;
    let ana = h.auth.state().user_by_name("ana").unwrap().unwrap();
    let uri = format!("/api/v1/users/{}", ana.id);
    let root = session_of(&h, "root");

    // Refused, and nothing else in the same request is applied.
    for body in [
        json!({"password": NEW_PASSWORD}),
        json!({"password": ""}),
        json!({"allowBasicApi": true}),
        json!({"role": "operator", "password": NEW_PASSWORD}),
        json!({"role": "operator", "allowBasicApi": true}),
        json!({"disabled": true, "resetTotp": true, "password": NEW_PASSWORD}),
    ] {
        let (s, v) = call(&h, &root, "PATCH", &uri, body.clone()).await;
        assert_eq!(s, StatusCode::CONFLICT, "{body}: {v}");
        assert_eq!(v["code"], "conflict", "{body}: {v}");
        assert!(
            v["detail"]
                .as_str()
                .is_some_and(|d| d.contains("signs in with fake")),
            "{body}: {v}"
        );
        let now = h.auth.state().user(ana.id).unwrap().unwrap();
        assert_eq!(
            (now.role.as_str(), now.disabled, now.allow_basic_api),
            ("viewer", false, false),
            "{body}"
        );
        assert_eq!(now.password_hash, telltale_store::state::NO_PASSWORD);
    }

    // Also when the flag is already on: turning it on is refused whatever it was, and it can be turned off.
    h.auth
        .state()
        .update_user(ana.id, None, None, Some(true))
        .unwrap();
    let (s, v) = call(&h, &root, "PATCH", &uri, json!({"allowBasicApi": true})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        h.auth
            .state()
            .user(ana.id)
            .unwrap()
            .unwrap()
            .allow_basic_api,
        "the refused request changed nothing"
    );

    // What an administrator may still do with such an account.
    let (s, v) = call(&h, &root, "PATCH", &uri, json!({"disabled": true})).await;
    assert_eq!(
        (s, v["disabled"].clone()),
        (StatusCode::OK, json!(true)),
        "{v}"
    );
    assert_eq!(v["oidcProvider"], "fake", "{v}");
    let (s, v) = call(&h, &root, "PATCH", &uri, json!({"disabled": false})).await;
    assert_eq!(
        (s, v["disabled"].clone()),
        (StatusCode::OK, json!(false)),
        "{v}"
    );
    let (s, v) = call(&h, &root, "PATCH", &uri, json!({"role": "operator"})).await;
    assert_eq!(
        (s, v["role"].clone()),
        (StatusCode::OK, json!("operator")),
        "{v}"
    );
    let (s, v) = call(&h, &root, "PATCH", &uri, json!({"allowBasicApi": false})).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // An administrator clears a two-factor sign-in.
    let secret = crate::auth::crypto::new_totp_secret();
    h.auth
        .state()
        .set_totp(ana.id, Some(&secret), true)
        .unwrap();
    let (_, hashes) = crate::auth::crypto::recovery_codes();
    h.auth.state().set_recovery_codes(ana.id, &hashes).unwrap();
    let (s, v) = call(&h, &root, "PATCH", &uri, json!({"resetTotp": true})).await;
    assert_eq!(
        (s, v["totpEnabled"].clone()),
        (StatusCode::OK, json!(false)),
        "{v}"
    );
    let now = h.auth.state().user(ana.id).unwrap().unwrap();
    assert!(!now.totp_enabled && now.totp_secret.is_none());
    assert_eq!(
        h.auth.state().recovery_codes_left(ana.id).unwrap(),
        0,
        "the recovery codes went with it"
    );
}

/// A code the authenticator app would show now for `secret`.
fn code_now(secret: &[u8]) -> String {
    totp_rs::Builder::new()
        .with_secret(secret.to_vec())
        .build()
        .unwrap()
        .generate_current()
        .to_string()
}

#[tokio::test]
async fn api_004_local_accounts_are_unchanged_by_the_provider_guards() {
    let h = harness(Settings::default());
    let vic = h
        .auth
        .create_user("vic", "a viewer password", Role::Viewer, false, 1)
        .unwrap();
    let who = session_of(&h, "vic");

    // Password: a wrong current one is refused as before; the right one changes it.
    let (s, v) = call(
        &h,
        &who,
        "POST",
        "/api/v1/auth/password",
        json!({"currentPassword": "not the password", "newPassword": NEW_PASSWORD}),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    let (s, v) = call(
        &h,
        &who,
        "POST",
        "/api/v1/auth/password",
        json!({"currentPassword": "a viewer password", "newPassword": NEW_PASSWORD}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let u = h.auth.state().user(vic.id).unwrap().unwrap();
    assert!(crate::auth::crypto::verify_password(
        NEW_PASSWORD,
        &u.password_hash
    ));

    // Two-factor: set up, turned on with a code from the app, turned off with the password.
    let (s, v) = call(&h, &who, "POST", "/api/v1/auth/totp/setup", Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["secretBase32"].as_str().is_some_and(|s| !s.is_empty()),
        "{v}"
    );
    let secret = h
        .auth
        .state()
        .user(vic.id)
        .unwrap()
        .unwrap()
        .totp_secret
        .unwrap();
    let (s, v) = call(
        &h,
        &who,
        "POST",
        "/api/v1/auth/totp/enable",
        json!({"code": code_now(&secret)}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["codes"].as_array().map(Vec::len), Some(10), "{v}");
    let (_, me) = call(&h, &who, "GET", "/api/v1/auth/me", Value::Null).await;
    assert_eq!(me["totpEnabled"], true, "{me}");
    let (s, v) = call(
        &h,
        &who,
        "POST",
        "/api/v1/auth/totp/disable",
        json!({"password": NEW_PASSWORD}),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert!(!h.auth.state().user(vic.id).unwrap().unwrap().totp_enabled);

    // An administrator still sets a password and HTTP Basic on a local account.
    let root = session_of(&h, "root");
    let uri = format!("/api/v1/users/{}", vic.id);
    let (s, v) = call(
        &h,
        &root,
        "PATCH",
        &uri,
        json!({"password": "another new password", "allowBasicApi": true}),
    )
    .await;
    assert_eq!(
        (s, v["allowBasicApi"].clone()),
        (StatusCode::OK, json!(true)),
        "{v}"
    );
    let u = h.auth.state().user(vic.id).unwrap().unwrap();
    assert!(crate::auth::crypto::verify_password(
        "another new password",
        &u.password_hash
    ));
}

/// The account's role asks for two-factor sign-in (`totp_required_roles`), which the password
/// sign-in enforces: a session made by a provider sign-in is not held to it, so the refusals above
/// leave such an account no step it needs.
#[tokio::test]
async fn api_004_a_provider_session_is_not_held_to_local_two_factor() {
    let h = harness(Settings {
        totp_required_roles: vec![Role::Admin],
        ..Settings::default()
    });
    let r = sign_in(&h, "sub-9", "ada", &["dns-admins"], false).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    let session = set_cookie(&r, "telltale_session").expect("a session is issued");
    let m = me(&h, &session).await;
    assert_eq!(m["role"], "admin", "{m}");
    assert_eq!(m["totpEnabled"], false, "{m}");
}
