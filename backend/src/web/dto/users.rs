use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use validator::Validate;

use crate::{
    common::{
        pagination::SortOrder,
        validation::{
            validate_bio_chars, validate_name_trimmed, validate_no_control_chars,
            validate_password_strength,
        },
    },
    database::mongodb::bson_dt_to_chrono,
    repository::user::{
        dao::user::{AccountStatus, User, UserProfileInfo},
        user_repository::UserProfilePatch,
    },
    web::dto::roles::RoleSummary,
};

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserResponse {
    pub id: String,
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    pub status: AccountStatus,
    pub email_verified: bool,
    pub roles: Vec<RoleSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
    pub profile: UserProfileInfo,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
}

impl UserResponse {
    pub fn from_user(
        user: User,
        roles: Vec<RoleSummary>,
        permissions: Option<Vec<String>>,
    ) -> Self {
        Self {
            id: user.id.to_hex(),
            first_name: user.first_name,
            last_name: user.last_name,
            email: user.email,
            status: user.status,
            email_verified: user.email_verified,
            roles,
            permissions,
            profile: user.profile,
            created_at: bson_dt_to_chrono(user.created_at),
            updated_at: bson_dt_to_chrono(user.updated_at),
            last_login_at: user.last_login_at.map(bson_dt_to_chrono),
        }
    }
}

#[derive(Clone, Deserialize, Validate, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    #[validate(custom(function = "validate_name_trimmed"))]
    pub first_name: String,
    #[validate(custom(function = "validate_name_trimmed"))]
    pub last_name: String,
    #[validate(email(message = "Must be a valid email address"))]
    pub email: String,
    #[validate(custom(function = "validate_password_strength"))]
    pub password: String,
    #[serde(default)]
    pub status: Option<AccountStatus>,
    #[serde(default)]
    pub email_verified: Option<bool>,
    #[serde(default)]
    #[validate(length(max = 100, message = "Cannot assign more than 100 roles"))]
    pub role_ids: Vec<String>,
    #[serde(default)]
    pub profile: Option<UserProfileUpdateDto>,
}

impl fmt::Debug for CreateUserRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateUserRequest")
            .field("first_name", &self.first_name)
            .field("last_name", &self.last_name)
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("status", &self.status)
            .field("email_verified", &self.email_verified)
            .field("role_ids", &self.role_ids)
            .field("profile", &self.profile)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, Validate, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    #[validate(custom(function = "validate_name_trimmed"))]
    pub first_name: Option<String>,
    #[validate(custom(function = "validate_name_trimmed"))]
    pub last_name: Option<String>,
    #[validate(email(message = "Must be a valid email address"))]
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub profile: Option<UserProfileUpdateDto>,
}

fn deserialize_nullable_string<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<String>::deserialize(deserializer)?))
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserProfileUpdateDto {
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    #[schema(value_type = Option<String>)]
    pub phone: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    #[schema(value_type = Option<String>)]
    pub job_title: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    #[schema(value_type = Option<String>)]
    pub department: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable_string")]
    #[schema(value_type = Option<String>)]
    pub bio: Option<Option<String>>,
}

fn validate_optional_profile_field(
    errors: &mut validator::ValidationErrors,
    field: &'static str,
    value: Option<&str>,
    max_chars: usize,
    length_msg: &'static str,
    char_validator: fn(&str) -> Result<(), validator::ValidationError>,
) {
    let Some(val) = value else {
        return;
    };
    if val.chars().count() > max_chars {
        let mut err = validator::ValidationError::new("length");
        err.message = Some(length_msg.into());
        errors.add(field, err);
    }
    if let Err(err) = char_validator(val) {
        errors.add(field, err);
    }
}

impl Validate for UserProfileUpdateDto {
    fn validate(&self) -> Result<(), validator::ValidationErrors> {
        let mut errors = validator::ValidationErrors::new();
        validate_optional_profile_field(
            &mut errors,
            "phone",
            self.phone.as_ref().and_then(|v| v.as_deref()),
            32,
            "Phone number must be at most 32 characters",
            validate_no_control_chars,
        );
        validate_optional_profile_field(
            &mut errors,
            "job_title",
            self.job_title.as_ref().and_then(|v| v.as_deref()),
            100,
            "Job title must be at most 100 characters",
            validate_no_control_chars,
        );
        validate_optional_profile_field(
            &mut errors,
            "department",
            self.department.as_ref().and_then(|v| v.as_deref()),
            100,
            "Department must be at most 100 characters",
            validate_no_control_chars,
        );
        validate_optional_profile_field(
            &mut errors,
            "bio",
            self.bio.as_ref().and_then(|v| v.as_deref()),
            500,
            "Bio must be at most 500 characters",
            validate_bio_chars,
        );
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

fn clean_patch_field(field: Option<Option<String>>) -> Option<Option<String>> {
    field.map(|inner| {
        inner
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    })
}

impl UserProfileUpdateDto {
    pub fn into_patch(self) -> UserProfilePatch {
        UserProfilePatch {
            phone: clean_patch_field(self.phone),
            job_title: clean_patch_field(self.job_title),
            department: clean_patch_field(self.department),
            bio: clean_patch_field(self.bio),
        }
    }
}

impl From<UserProfileUpdateDto> for UserProfileInfo {
    fn from(dto: UserProfileUpdateDto) -> Self {
        let patch = dto.into_patch();
        Self {
            phone: patch.phone.flatten(),
            job_title: patch.job_title.flatten(),
            department: patch.department.flatten(),
            bio: patch.bio.flatten(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Validate, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserStatusRequest {
    pub status: AccountStatus,
}

#[derive(Debug, Clone, Deserialize, Validate, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRolesRequest {
    #[validate(length(
        min = 1,
        max = 100,
        message = "A user must have 1 to 100 assigned roles"
    ))]
    pub role_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct ListUsersQuery {
    pub page: Option<u64>,
    pub page_size: Option<u64>,
    pub search: Option<String>,
    pub status: Option<AccountStatus>,
    pub sort_by: Option<String>,
    pub sort_order: Option<SortOrder>,
}
