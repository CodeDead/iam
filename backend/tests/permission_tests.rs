#![allow(clippy::unwrap_used, clippy::expect_used)]

use actix_web::{App, http::StatusCode, test, web};
use serde_json::{Value, json};

use auth_backend::{app::configure_app_services, test_support::create_test_app_state};

#[actix_web::test]
async fn permission_crud_and_system_permission_protection() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    let login_resp = test::call_service(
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
    let login_body: Value = test::read_body_json(login_resp).await;
    let sa_token = login_body["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Create custom permission
    let create_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/permissions")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "resource": "reports",
                "action": "export",
                "description": "Export compliance reports"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created_body: Value = test::read_body_json(create_resp).await;
    assert_eq!(created_body["data"]["name"], "reports.export");
    assert_eq!(created_body["data"]["is_system"], false);
    let perm_id = created_body["data"]["id"].as_str().unwrap().to_string();

    // Duplicate permission returns 409
    let dup_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/permissions")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "resource": "reports",
                "action": "export",
                "description": "Duplicate"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(dup_resp.status(), StatusCode::CONFLICT);

    // Update custom permission
    let update_resp = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/permissions/{perm_id}"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "description": "Export financial and compliance reports"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(update_resp.status(), StatusCode::OK);

    // System permission cannot be modified or deleted
    let sys_perm_id = state
        .permission_repo
        .find_by_name("users.read")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();

    let update_sys = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/permissions/{sys_perm_id}"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({ "description": "Tampered" }))
            .to_request(),
    )
    .await;
    assert_eq!(update_sys.status(), StatusCode::FORBIDDEN);

    let delete_sys = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri(&format!("/api/v1/permissions/{sys_perm_id}"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(delete_sys.status(), StatusCode::FORBIDDEN);

    // Associated roles lookup works
    let assoc_roles = test::call_service(
        &app,
        test::TestRequest::get()
            .uri(&format!("/api/v1/permissions/{sys_perm_id}/roles"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(assoc_roles.status(), StatusCode::OK);
    let roles_body: Value = test::read_body_json(assoc_roles).await;
    assert!(!roles_body["data"].as_array().unwrap().is_empty());

    // Delete custom permission
    let delete_custom = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri(&format!("/api/v1/permissions/{perm_id}"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(delete_custom.status(), StatusCode::NO_CONTENT);
}

#[actix_web::test]
async fn non_super_admin_cannot_rename_custom_permission_resource_or_action() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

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
    let sa_token = test::read_body_json::<Value, _>(sa_login).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Super Admin creates custom permission widgets.read
    let create_perm = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/permissions")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "resource": "widgets",
                "action": "read",
                "description": "Read widgets"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(create_perm.status(), StatusCode::CREATED);
    let perm_id = test::read_body_json::<Value, _>(create_perm).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let perms_read_id = state
        .permission_repo
        .find_by_name("permissions.read")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();
    let perms_update_id = state
        .permission_repo
        .find_by_name("permissions.update")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();

    // Create a custom role holding permissions.read, permissions.update, and widgets.read
    let create_role = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "name": "Widget Perm Editor",
                "description": "Can edit custom widget permission",
                "permission_ids": [perms_read_id, perms_update_id, perm_id]
            }))
            .to_request(),
    )
    .await;
    assert_eq!(create_role.status(), StatusCode::CREATED);
    let role_id = test::read_body_json::<Value, _>(create_role).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Create delegated admin user with that custom role
    let create_user = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/users")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "first_name": "Widget",
                "last_name": "Editor",
                "email": "widget-editor@test.local",
                "password": "StrongPassword123!",
                "role_ids": [role_id]
            }))
            .to_request(),
    )
    .await;
    assert_eq!(create_user.status(), StatusCode::CREATED);

    let editor_login = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/login")
            .set_json(json!({
                "email": "widget-editor@test.local",
                "password": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    let editor_token = test::read_body_json::<Value, _>(editor_login).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Updating description is allowed
    let desc_update = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/permissions/{perm_id}"))
            .insert_header(("Authorization", format!("Bearer {editor_token}")))
            .set_json(json!({ "description": "Read widget inventory" }))
            .to_request(),
    )
    .await;
    assert_eq!(desc_update.status(), StatusCode::OK);

    // Renaming resource/action by non-Super-Admin must be forbidden
    let rename_attempt = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/permissions/{perm_id}"))
            .insert_header(("Authorization", format!("Bearer {editor_token}")))
            .set_json(json!({ "resource": "billing", "action": "admin" }))
            .to_request(),
    )
    .await;
    assert_eq!(rename_attempt.status(), StatusCode::FORBIDDEN);
    let err_body: Value = test::read_body_json(rename_attempt).await;
    assert_eq!(err_body["error"]["code"], "PRIVILEGE_ESCALATION_DENIED");
}
