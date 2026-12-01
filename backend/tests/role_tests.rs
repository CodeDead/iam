#![allow(clippy::unwrap_used, clippy::expect_used)]

use actix_web::{App, http::StatusCode, test, web};
use serde_json::{Value, json};

use auth_backend::{
    app::configure_app_services, database::seed::ROLE_USER, test_support::create_test_app_state,
};

#[actix_web::test]
async fn role_crud_system_role_protection_and_immediate_permission_revocation() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    // Login as Super Administrator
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

    // Register a regular user
    let reg_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/register")
            .set_json(json!({
                "first_name": "Bob",
                "last_name": "Builder",
                "email": "bob@test.local",
                "password": "BobPassword123!",
                "password_confirmation": "BobPassword123!"
            }))
            .to_request(),
    )
    .await;
    let reg_body: Value = test::read_body_json(reg_resp).await;
    let bob_token = reg_body["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let bob_id = reg_body["data"]["user"]["id"].as_str().unwrap().to_string();

    // Scenario 3: Regular user cannot create roles (403)
    let forbidden_create = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {bob_token}")))
            .set_json(json!({
                "name": "Hacker",
                "description": "Unauthorized role",
                "permission_ids": []
            }))
            .to_request(),
    )
    .await;
    assert_eq!(forbidden_create.status(), StatusCode::FORBIDDEN);

    let users_read_id = state
        .permission_repo
        .find_by_name("users.read")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();
    let profile_read_id = state
        .permission_repo
        .find_by_name("profile.read")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();

    // Super Admin creates custom role "Auditor" with users.read
    let create_role_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "name": "Auditor",
                "description": "Read-only user auditor",
                "permission_ids": [users_read_id, profile_read_id]
            }))
            .to_request(),
    )
    .await;
    assert_eq!(create_role_resp.status(), StatusCode::CREATED);
    let role_body: Value = test::read_body_json(create_role_resp).await;
    let auditor_role_id = role_body["data"]["id"].as_str().unwrap().to_string();

    // Assign Auditor role to Bob (increments token_version and revokes old sessions)
    let assign_resp = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/users/{bob_id}/roles"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({ "role_ids": [auditor_role_id] }))
            .to_request(),
    )
    .await;
    assert_eq!(assign_resp.status(), StatusCode::OK);

    // Bob's previous JWT is immediately invalidated upon role change (401 SESSION_REVOKED)
    let bob_old_token_resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/users")
            .insert_header(("Authorization", format!("Bearer {bob_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(bob_old_token_resp.status(), StatusCode::UNAUTHORIZED);

    // Bob signs in again to receive a fresh JWT with the updated Auditor role
    let bob_relogin_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/login")
            .set_json(json!({
                "email": "bob@test.local",
                "password": "BobPassword123!"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(bob_relogin_resp.status(), StatusCode::OK);
    let bob_relogin_body: Value = test::read_body_json(bob_relogin_resp).await;
    let bob_token = bob_relogin_body["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Bob can now list users with his fresh JWT
    let bob_list_ok = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/users")
            .insert_header(("Authorization", format!("Bearer {bob_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(bob_list_ok.status(), StatusCode::OK);

    // Scenario 5: Bob cannot modify role permissions without roles.update (403)
    let bob_mod_perms = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/roles/{auditor_role_id}/permissions"))
            .insert_header(("Authorization", format!("Bearer {bob_token}")))
            .set_json(json!({ "permission_ids": [] }))
            .to_request(),
    )
    .await;
    assert_eq!(bob_mod_perms.status(), StatusCode::FORBIDDEN);

    // Scenario 9: Super Admin revokes users.read from Auditor role -> Bob IMMEDIATELY loses access!
    let revoke_perm_resp = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/roles/{auditor_role_id}/permissions"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({ "permission_ids": [profile_read_id] }))
            .to_request(),
    )
    .await;
    assert_eq!(revoke_perm_resp.status(), StatusCode::OK);

    let bob_list_revoked = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/users")
            .insert_header(("Authorization", format!("Bearer {bob_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(bob_list_revoked.status(), StatusCode::FORBIDDEN);

    // Protected system role cannot be deleted
    let system_user_role_id = state
        .role_repo
        .find_by_name(ROLE_USER)
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();
    let delete_sys_role = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri(&format!("/api/v1/roles/{system_user_role_id}"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(delete_sys_role.status(), StatusCode::FORBIDDEN);

    // Custom role can be deleted cleanly, and Bob falls back to the default User role (never 0 roles)
    let delete_custom = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri(&format!("/api/v1/roles/{auditor_role_id}"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(delete_custom.status(), StatusCode::NO_CONTENT);

    let bob_after_delete = state
        .user_repo
        .find_by_email("bob@test.local")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bob_after_delete.roles.len(), 1);
    assert_eq!(bob_after_delete.roles[0].to_hex(), system_user_role_id);
}

#[actix_web::test]
async fn non_super_admin_cannot_strip_system_or_higher_privileged_roles() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    // Login as Super Administrator
    let sa_resp = test::call_service(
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
    let sa_body: Value = test::read_body_json(sa_resp).await;
    let sa_token = sa_body["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Super Admin creates a custom role holding permissions.create (which Administrator lacks)
    let perm_create_id = state
        .permission_repo
        .find_by_name("permissions.create")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();
    let elevated_role_resp = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "name": "Schema Architect",
                "description": "Can create permissions",
                "permission_ids": [perm_create_id]
            }))
            .to_request(),
    )
    .await;
    assert_eq!(elevated_role_resp.status(), StatusCode::CREATED);
    let elevated_role_body: Value = test::read_body_json(elevated_role_resp).await;
    let elevated_role_id = elevated_role_body["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Create an Administrator user (has roles.update & roles.delete, lacks permissions.create)
    let admin_role_id = state
        .role_repo
        .find_by_name("Administrator")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();
    let create_admin = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/users")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "first_name": "Sub",
                "last_name": "Admin",
                "email": "subadmin@test.local",
                "password": "SubAdminPassword123!",
                "role_ids": [admin_role_id]
            }))
            .to_request(),
    )
    .await;
    assert_eq!(create_admin.status(), StatusCode::CREATED);

    let sub_login = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/login")
            .set_json(json!({
                "email": "subadmin@test.local",
                "password": "SubAdminPassword123!"
            }))
            .to_request(),
    )
    .await;
    let sub_body: Value = test::read_body_json(sub_login).await;
    let sub_token = sub_body["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Administrator cannot wipe permissions on a system role (User)
    let user_role_id = state
        .role_repo
        .find_by_name(ROLE_USER)
        .await
        .unwrap()
        .unwrap()
        .id
        .to_hex();
    let strip_sys = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/roles/{user_role_id}/permissions"))
            .insert_header(("Authorization", format!("Bearer {sub_token}")))
            .set_json(json!({ "permission_ids": [] }))
            .to_request(),
    )
    .await;
    assert_eq!(strip_sys.status(), StatusCode::FORBIDDEN);

    // Administrator cannot wipe permissions on or delete a higher-privileged custom role
    let strip_custom = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/roles/{elevated_role_id}/permissions"))
            .insert_header(("Authorization", format!("Bearer {sub_token}")))
            .set_json(json!({ "permission_ids": [] }))
            .to_request(),
    )
    .await;
    assert_eq!(strip_custom.status(), StatusCode::FORBIDDEN);

    let delete_custom = test::call_service(
        &app,
        test::TestRequest::delete()
            .uri(&format!("/api/v1/roles/{elevated_role_id}"))
            .insert_header(("Authorization", format!("Bearer {sub_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(delete_custom.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn duplicate_role_names_are_rejected_case_insensitively_and_403_hides_permission_names() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    let sa_resp = test::call_service(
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
    let sa_token = test::read_body_json::<Value, _>(sa_resp).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let first = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "name": "Content Editor",
                "description": "Edits content",
                "permission_ids": []
            }))
            .to_request(),
    )
    .await;
    assert_eq!(first.status(), StatusCode::CREATED);

    // Case-variant duplicate must be rejected with 409 CONFLICT
    let duplicate = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "name": "content editor",
                "description": "Case-variant duplicate",
                "permission_ids": []
            }))
            .to_request(),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);

    // Unprivileged user hitting a permission-protected endpoint receives generic 403 without permission name leakage
    let reg = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/auth/register")
            .set_json(json!({
                "first_name": "Plain",
                "last_name": "User",
                "email": "plain@test.local",
                "password": "StrongPassword123!",
                "password_confirmation": "StrongPassword123!"
            }))
            .to_request(),
    )
    .await;
    let plain_token = test::read_body_json::<Value, _>(reg).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let forbidden = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {plain_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    let body: Value = test::read_body_json(forbidden).await;
    let msg = body["error"]["message"].as_str().unwrap();
    assert!(
        !msg.contains("roles.read"),
        "403 error message must not leak internal permission name: {msg}"
    );
}

#[actix_web::test]
async fn custom_role_allows_case_only_rename_and_lists_ascending_by_default() {
    let state = create_test_app_state().await.unwrap();
    let app = test::init_service(
        App::new().configure(|cfg| configure_app_services(cfg, web::Data::new(state.clone()))),
    )
    .await;

    let sa_resp = test::call_service(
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
    let sa_token = test::read_body_json::<Value, _>(sa_resp).await["data"]["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let created = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "name": "content editor",
                "description": "Edits content",
                "permission_ids": []
            }))
            .to_request(),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let role_id = test::read_body_json::<Value, _>(created).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Case-only rename of the same role must succeed (must not self-conflict under case-insensitive lookup).
    let renamed = test::call_service(
        &app,
        test::TestRequest::put()
            .uri(&format!("/api/v1/roles/{role_id}"))
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .set_json(json!({
                "name": "Content Editor"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(renamed.status(), StatusCode::OK);
    let renamed_body: Value = test::read_body_json(renamed).await;
    assert_eq!(renamed_body["data"]["name"], "Content Editor");

    // Default role listing sorts ascending (A -> Z) by name.
    let listed = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/roles")
            .insert_header(("Authorization", format!("Bearer {sa_token}")))
            .to_request(),
    )
    .await;
    assert_eq!(listed.status(), StatusCode::OK);
    let list_body: Value = test::read_body_json(listed).await;
    let names: Vec<String> = list_body["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_string())
        .collect();
    let mut expected = names.clone();
    expected.sort();
    assert_eq!(names, expected);
}
