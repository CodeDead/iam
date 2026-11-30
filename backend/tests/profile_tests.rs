#![allow(clippy::unwrap_used, clippy::expect_used)]

use actix_web::{App, http::StatusCode, test, web};
use serde_json::{Value, json};

use auth_backend::{app::configure_app_services, test_support::create_test_app_state};

#[actix_web::test]
async fn self_service_account_deletion_verifies_password_protects_last_super_admin_and_audits() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    // 1. Login as the only Super Administrator
    let sa_login = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/login")
            .set_json(json!({
                "email": "superadmin@test.local",
                "password": "SuperAdmin123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(sa_login.status(), StatusCode::OK);
    let sa_token = test::read_body_json::<Value, _>(sa_login).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Last active Super Administrator cannot delete own account
    let sa_delete = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({ "current_password": "SuperAdmin123!" }))
            .to_request(),
    )
    .await;
    assert_eq!(sa_delete.status(), StatusCode::CONFLICT);
    let sa_delete_body: Value = test::read_body_json(sa_delete).await;
    assert_eq!(
        sa_delete_body["error"]["code"],
        "LAST_SUPER_ADMIN_PROTECTED"
    );

    // 3. Register a standard user
    let reg = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/register")
            .set_json(json!({
                "first_name": "Self",
                "last_name": "Delete",
                "email": "selfdelete@test.local",
                "password": "StrongPassword123!",
                "password_confirmation": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(reg.status(), StatusCode::CREATED);
    let user_token = test::read_body_json::<Value, _>(reg).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 4. Wrong current password is rejected with 400
    let wrong_pw = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {user_token}")))
            .set_json(json!({ "current_password": "WrongPassword123!" }))
            .to_request(),
    )
    .await;
    assert_eq!(wrong_pw.status(), StatusCode::BAD_REQUEST);
    let wrong_pw_body: Value = test::read_body_json(wrong_pw).await;
    assert_eq!(wrong_pw_body["error"]["code"], "INVALID_CURRENT_PASSWORD");

    // 5. Correct password permanently deletes the account and clears cookies
    let ok_delete = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {user_token}")))
            .set_json(json!({ "current_password": "StrongPassword123!" }))
            .to_request(),
    )
    .await;
    assert_eq!(ok_delete.status(), StatusCode::OK);
    assert!(
        ok_delete
            .response()
            .cookies()
            .any(|c| c.name() == "refresh_token" && c.value().is_empty())
    );

    // 6. Former access token is now rejected and user cannot sign in
    let me_after = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/auth/me")
            .insert_header(("Authorization", format!("Bearer {user_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(me_after.status(), StatusCode::UNAUTHORIZED);

    // 7. Audit log recorded profile.account_deleted
    let logs = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/audit-logs?action=profile.account_deleted")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(logs.status(), StatusCode::OK);
    let logs_body: Value = test::read_body_json(logs).await;
    let items = logs_body["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["actor_email"], "selfdelete@test.local");
}

#[actix_web::test]
async fn profile_email_change_requires_password_revokes_sessions_and_rejects_control_chars() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    let reg = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/register")
            .set_json(json!({
                "first_name": "Email",
                "last_name": "Changer",
                "email": "old-email@test.local",
                "password": "StrongPassword123!",
                "password_confirmation": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(reg.status(), StatusCode::CREATED);
    let token = test::read_body_json::<Value, _>(reg).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Control chars in profile phone/job_title are rejected (422)
    let bad_profile = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(json!({
                "profile": {
                    "phone": "+12345\nInjected",
                    "bio": "Line1\nLine2"
                }
            }))
            .to_request(),
    )
    .await;
    assert_eq!(bad_profile.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Changing email without current_password fails with 400 CURRENT_PASSWORD_REQUIRED
    let missing_pw = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(json!({
                "email": "new-email@test.local"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(missing_pw.status(), StatusCode::BAD_REQUEST);
    let missing_pw_body: Value = test::read_body_json(missing_pw).await;
    assert_eq!(
        missing_pw_body["error"]["code"],
        "CURRENT_PASSWORD_REQUIRED"
    );

    // 3. Wrong current_password fails with 400 INVALID_CURRENT_PASSWORD
    let wrong_pw = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(json!({
                "email": "new-email@test.local",
                "current_password": "WrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(wrong_pw.status(), StatusCode::BAD_REQUEST);

    // 4. Correct current_password updates email, clears cookies, and revokes active access token
    let ok_email = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(json!({
                "email": "new-email@test.local",
                "current_password": "StrongPassword123!",
                "profile": {
                    "bio": "Line1\nLine2"
                }
            }))
            .to_request(),
    )
    .await;
    assert_eq!(ok_email.status(), StatusCode::OK);
    assert!(
        ok_email
            .response()
            .cookies()
            .any(|c| c.name() == "refresh_token" && c.value().is_empty())
    );
    let ok_body: Value = test::read_body_json(ok_email).await;
    assert_eq!(ok_body["data"]["email"], "new-email@test.local");
    assert_eq!(ok_body["data"]["email_verified"], false);

    // Old access token must be invalidated immediately via token_version bump
    let me_after = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/auth/me")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_request(),
    )
    .await;
    assert_eq!(me_after.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn last_super_admin_cannot_self_lockout_via_email_change_when_verification_required() {
    let mut base = create_test_app_state().await.unwrap();
    let mut settings = (*base.settings).clone();
    settings.app.require_email_verification = true;
    base.settings = std::sync::Arc::new(settings);
    let state = auth_backend::app::AppState::from_repositories(
        base.settings,
        None,
        base.jwt_service,
        base.user_repo,
        base.role_repo,
        base.permission_repo,
        base.refresh_token_repo,
        base.organisation_repo,
        base.audit_repo,
    );
    let state_data = web::Data::new(state);
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, state_data.clone())),
    )
    .await;

    let login = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/login")
            .set_json(json!({
                "email": "superadmin@test.local",
                "password": "SuperAdmin123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let sa_token = test::read_body_json::<Value, _>(login).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let change_email = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "email": "new-superadmin@test.local",
                "current_password": "SuperAdmin123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(change_email.status(), StatusCode::CONFLICT);
    let err_body: Value = test::read_body_json(change_email).await;
    assert_eq!(err_body["error"]["code"], "LAST_SUPER_ADMIN_PROTECTED");
}

#[actix_web::test]
async fn partial_profile_update_preserves_omitted_fields_and_clears_explicit_nulls() {
    let state = create_test_app_state().await.unwrap();
    let state_data = web::Data::new(state);
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, state_data.clone())),
    )
    .await;

    let reg = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/register")
            .set_json(json!({
                "first_name": "Partial",
                "last_name": "Profile",
                "email": "partial-profile@test.local",
                "password": "StrongPassword123!",
                "password_confirmation": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(reg.status(), StatusCode::CREATED);
    let token = test::read_body_json::<Value, _>(reg).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Populate all four profile fields
    let initial = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(json!({
                "profile": {
                    "phone": "+1-555-0100",
                    "job_title": "Security Engineer",
                    "department": "Platform",
                    "bio": "Initial bio"
                }
            }))
            .to_request(),
    )
    .await;
    assert_eq!(initial.status(), StatusCode::OK);

    // Partial update specifying only bio must preserve phone, job_title, and department
    let partial = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(json!({
                "profile": {
                    "bio": "Updated bio only"
                }
            }))
            .to_request(),
    )
    .await;
    assert_eq!(partial.status(), StatusCode::OK);
    let partial_body: Value = test::read_body_json(partial).await;
    assert_eq!(partial_body["data"]["profile"]["phone"], "+1-555-0100");
    assert_eq!(
        partial_body["data"]["profile"]["job_title"],
        "Security Engineer"
    );
    assert_eq!(partial_body["data"]["profile"]["department"], "Platform");
    assert_eq!(partial_body["data"]["profile"]["bio"], "Updated bio only");

    // Explicit null or whitespace-only string clears only those specified fields
    let clear_some = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token}")))
            .set_json(json!({
                "profile": {
                    "phone": null,
                    "department": "   "
                }
            }))
            .to_request(),
    )
    .await;
    assert_eq!(clear_some.status(), StatusCode::OK);
    let clear_body: Value = test::read_body_json(clear_some).await;
    assert!(clear_body["data"]["profile"]["phone"].is_null());
    assert!(clear_body["data"]["profile"]["department"].is_null());
    assert_eq!(
        clear_body["data"]["profile"]["job_title"],
        "Security Engineer"
    );
    assert_eq!(clear_body["data"]["profile"]["bio"], "Updated bio only");
}

#[actix_web::test]
async fn profile_password_endpoints_enforce_temporary_account_lockout_and_revoke_sessions() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    // 1. Register user A (active session) and lock their account via 5 failed /auth/login attempts
    let reg_a = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/register")
            .set_json(json!({
                "first_name": "Locked",
                "last_name": "ProfileA",
                "email": "locked-profile-a@test.local",
                "password": "StrongPassword123!",
                "password_confirmation": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(reg_a.status(), StatusCode::CREATED);
    let token_a = test::read_body_json::<Value, _>(reg_a).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    for _ in 0..5 {
        let fail_login = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/v1/auth/login")
                .set_json(json!({
                    "email": "locked-profile-a@test.local",
                    "password": "WrongPassword999!"
                }))
                .to_request(),
        )
        .await;
        assert_eq!(fail_login.status(), StatusCode::UNAUTHORIZED);
    }

    // While temporarily locked, password-verified profile mutations must be rejected with 403
    // ACCOUNT_TEMPORARILY_LOCKED (cannot bypass lockout to brute-force current_password).
    let locked_pw = test::call_service(
        &app,
        test::TestRequest::patch()
            .uri("/api/v1/profile/password")
            .insert_header(("Authorization", format!("Bearer {token_a}")))
            .set_json(json!({
                "current_password": "StrongPassword123!",
                "new_password": "NewStrongPassword456!",
                "new_password_confirmation": "NewStrongPassword456!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(locked_pw.status(), StatusCode::FORBIDDEN);
    let locked_pw_body: Value = test::read_body_json(locked_pw).await;
    assert_eq!(
        locked_pw_body["error"]["code"],
        "ACCOUNT_TEMPORARILY_LOCKED"
    );

    let locked_email = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token_a}")))
            .set_json(json!({
                "email": "locked-profile-a-new@test.local",
                "current_password": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(locked_email.status(), StatusCode::FORBIDDEN);
    let locked_email_body: Value = test::read_body_json(locked_email).await;
    assert_eq!(
        locked_email_body["error"]["code"],
        "ACCOUNT_TEMPORARILY_LOCKED"
    );

    let locked_delete = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri("/api/v1/profile")
            .insert_header(("Authorization", format!("Bearer {token_a}")))
            .set_json(json!({ "current_password": "StrongPassword123!" }))
            .to_request(),
    )
    .await;
    assert_eq!(locked_delete.status(), StatusCode::FORBIDDEN);
    let locked_delete_body: Value = test::read_body_json(locked_delete).await;
    assert_eq!(
        locked_delete_body["error"]["code"],
        "ACCOUNT_TEMPORARILY_LOCKED"
    );

    // 2. Register user B and fail 5 current_password checks -> locks account & revokes active session
    let reg_b = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/register")
            .set_json(json!({
                "first_name": "Locked",
                "last_name": "ProfileB",
                "email": "locked-profile-b@test.local",
                "password": "StrongPassword123!",
                "password_confirmation": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(reg_b.status(), StatusCode::CREATED);
    let token_b = test::read_body_json::<Value, _>(reg_b).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    for _ in 0..5 {
        let wrong = test::call_service(
            &app,
            test::TestRequest::patch()
                .uri("/api/v1/profile/password")
                .insert_header(("Authorization", format!("Bearer {token_b}")))
                .set_json(json!({
                    "current_password": "WrongPassword999!",
                    "new_password": "NewStrongPassword456!",
                    "new_password_confirmation": "NewStrongPassword456!"
                }))
                .to_request(),
        )
        .await;
        assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
    }

    let me_b_after = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/auth/me")
            .insert_header(("Authorization", format!("Bearer {token_b}")))
            .to_request(),
    )
    .await;
    assert_eq!(me_b_after.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn stale_token_version_guards_reject_concurrent_password_and_delete_mutations() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    let reg = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/register")
            .set_json(json!({
                "first_name": "Guard",
                "last_name": "Check",
                "email": "guard-check@test.local",
                "password": "StrongPassword123!",
                "password_confirmation": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(reg.status(), StatusCode::CREATED);

    let user = state
        .user_repo
        .find_by_email("guard-check@test.local")
        .await
        .unwrap()
        .unwrap();

    let now = mongodb::bson::DateTime::now();

    // Stale expected_token_version must reject password update and account deletion
    let stale_pw = state
        .user_repo
        .update_password(
            user.id,
            user.token_version + 1,
            "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
            now,
        )
        .await
        .unwrap();
    assert!(!stale_pw);

    let stale_del = state
        .user_repo
        .delete_if_active(user.id, user.token_version + 1, now)
        .await
        .unwrap();
    assert!(!stale_del);

    // Matching expected_token_version succeeds and bumps token_version
    let ok_pw = state
        .user_repo
        .update_password(
            user.id,
            user.token_version,
            "$argon2id$v=19$m=19456,t=2,p=1$fake$hash",
            now,
        )
        .await
        .unwrap();
    assert!(ok_pw);

    // Prior token_version is now stale for delete_if_active, while new version succeeds
    assert!(
        !state
            .user_repo
            .delete_if_active(user.id, user.token_version, now)
            .await
            .unwrap()
    );
    assert!(
        state
            .user_repo
            .delete_if_active(user.id, user.token_version + 1, now)
            .await
            .unwrap()
    );
}
