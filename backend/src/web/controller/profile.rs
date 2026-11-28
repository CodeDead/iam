use actix_web::{HttpResponse, web};

use crate::{
    app::AppState,
    common::{
        errors::AppError,
        responses::{ApiResponse, EmptyData, ErrorResponse},
    },
    middleware::AuthenticatedUser,
    web::{
        controller::auth::clear_auth_cookies,
        dto::{
            profile::{ChangePasswordRequest, DeleteAccountRequest, UpdateProfileRequest},
            users::UserResponse,
        },
    },
};

#[utoipa::path(
    get,
    path = "/api/v1/profile",
    tag = "Profile",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Current user profile", body = ApiResponse<UserResponse>)
    )
)]
pub async fn get_profile(
    actor: AuthenticatedUser,
    state: web::Data<AppState>,
) -> Result<HttpResponse, AppError> {
    let profile = state.profile_service.get_profile(&actor).await?;
    Ok(ApiResponse::ok(profile, "Profile retrieved successfully"))
}

#[utoipa::path(
    put,
    path = "/api/v1/profile",
    tag = "Profile",
    security(("bearer_auth" = [])),
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "Profile updated", body = ApiResponse<UserResponse>),
        (status = 400, description = "Current password required or incorrect when changing email", body = ErrorResponse),
        (status = 403, description = "Account is no longer active or temporarily locked", body = ErrorResponse),
        (status = 409, description = "Email already in use or last active Super Administrator protected", body = ErrorResponse),
        (status = 422, description = "Validation error", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse)
    )
)]
pub async fn update_profile(
    actor: AuthenticatedUser,
    state: web::Data<AppState>,
    body: web::Json<UpdateProfileRequest>,
) -> Result<HttpResponse, AppError> {
    let (updated, email_changed) = state
        .profile_service
        .update_profile(&actor, body.into_inner())
        .await?;

    let mut response = HttpResponse::Ok();
    let message = if email_changed {
        clear_auth_cookies(&mut response, &state.settings.cookie);
        "Profile updated and email changed; existing sessions have been revoked"
    } else {
        "Profile updated successfully"
    };

    Ok(response.json(ApiResponse {
        success: true,
        data: updated,
        message: message.to_string(),
    }))
}

#[utoipa::path(
    patch,
    path = "/api/v1/profile/password",
    tag = "Profile",
    security(("bearer_auth" = [])),
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "Password changed successfully", body = ApiResponse<EmptyData>),
        (status = 400, description = "Current password incorrect or new password unchanged", body = ErrorResponse),
        (status = 403, description = "Account is no longer active or temporarily locked", body = ErrorResponse),
        (status = 422, description = "Validation error", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse)
    )
)]
pub async fn change_password(
    actor: AuthenticatedUser,
    state: web::Data<AppState>,
    body: web::Json<ChangePasswordRequest>,
) -> Result<HttpResponse, AppError> {
    state
        .profile_service
        .change_password(&actor, body.into_inner())
        .await?;

    let mut response = HttpResponse::Ok();
    clear_auth_cookies(&mut response, &state.settings.cookie);

    Ok(response.json(ApiResponse {
        success: true,
        data: EmptyData {},
        message: "Password changed successfully; all existing sessions have been revoked"
            .to_string(),
    }))
}

#[utoipa::path(
    delete,
    path = "/api/v1/profile",
    tag = "Profile",
    security(("bearer_auth" = [])),
    request_body = DeleteAccountRequest,
    responses(
        (status = 200, description = "Account permanently deleted", body = ApiResponse<EmptyData>),
        (status = 400, description = "Current password is incorrect", body = ErrorResponse),
        (status = 403, description = "Account is no longer active or temporarily locked", body = ErrorResponse),
        (status = 409, description = "Cannot delete the last active Super Administrator or last active owner of a shared organisation", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse)
    )
)]
pub async fn delete_account(
    actor: AuthenticatedUser,
    state: web::Data<AppState>,
    body: web::Json<DeleteAccountRequest>,
) -> Result<HttpResponse, AppError> {
    state
        .profile_service
        .delete_account(&actor, body.into_inner())
        .await?;

    let mut response = HttpResponse::Ok();
    clear_auth_cookies(&mut response, &state.settings.cookie);

    Ok(response.json(ApiResponse {
        success: true,
        data: EmptyData {},
        message: "Your account has been permanently deleted".to_string(),
    }))
}
