use std::{collections::HashMap, sync::Arc};

use chrono::{Duration, Utc};
use mongodb::bson::DateTime as BsonDateTime;

use crate::{
    common::{errors::AppError, pagination::SortOrder},
    database::mongodb::bson_dt_to_chrono,
    middleware::AuthenticatedUser,
    repository::{
        audit::audit_log_repository::{AuditLogFilter, AuditLogRepository},
        auth::refresh_token_repository::RefreshTokenRepository,
        organisation::{
            dao::organisation::OrganisationMemberStatus,
            organisation_repository::OrganisationRepository,
        },
        permission::permission_repository::PermissionRepository,
        role::role_repository::{RoleFilter, RoleRepository},
        user::{dao::user::AccountStatus, user_repository::UserRepository},
    },
    web::dto::{
        dashboard::{
            AuditStats, DailyActivityPoint, DashboardStatsResponse, OrganisationSizeItem,
            OrganisationStats, PermissionStats, RecentAuditEvent, ResourceCountItem,
            RoleDistributionItem, RoleStats, UserStats,
        },
        organisations::UserOrganisationSummary,
    },
};

const ACTIVITY_WINDOW_DAYS: i64 = 7;
const MAX_DASHBOARD_ROLES: u64 = 20;
const MAX_DASHBOARD_ORGANISATIONS: u64 = 8;
const MAX_RECENT_AUDIT_EVENTS: u64 = 6;

#[derive(Clone)]
pub struct DashboardService {
    user_repo: Arc<dyn UserRepository>,
    role_repo: Arc<dyn RoleRepository>,
    permission_repo: Arc<dyn PermissionRepository>,
    refresh_token_repo: Arc<dyn RefreshTokenRepository>,
    organisation_repo: Arc<dyn OrganisationRepository>,
    audit_repo: Arc<dyn AuditLogRepository>,
}

impl DashboardService {
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        role_repo: Arc<dyn RoleRepository>,
        permission_repo: Arc<dyn PermissionRepository>,
        refresh_token_repo: Arc<dyn RefreshTokenRepository>,
        organisation_repo: Arc<dyn OrganisationRepository>,
        audit_repo: Arc<dyn AuditLogRepository>,
    ) -> Self {
        Self {
            user_repo,
            role_repo,
            permission_repo,
            refresh_token_repo,
            organisation_repo,
            audit_repo,
        }
    }

    pub async fn get_stats(
        &self,
        actor: &AuthenticatedUser,
    ) -> Result<DashboardStatsResponse, AppError> {
        let now = Utc::now();
        let since_24h = BsonDateTime::from_millis((now - Duration::hours(24)).timestamp_millis());
        let since_7d = BsonDateTime::from_millis(
            (now - Duration::days(ACTIVITY_WINDOW_DAYS)).timestamp_millis(),
        );

        let can_read_users = actor.has_permission("users.read");
        let can_read_roles = actor.has_permission("roles.read");
        let can_read_permissions = actor.has_permission("permissions.read");
        let can_read_organisations = actor.has_permission("organisations.read");
        let can_read_audit = actor.has_permission("audit_logs.read");

        let my_sessions_fut = async {
            self.refresh_token_repo
                .count_active_for_user(actor.user_id)
                .await
        };

        let my_orgs_fut = async {
            let my_org_docs = self
                .organisation_repo
                .find_by_member_user_id(actor.user_id)
                .await?;
            let my_organisations: Vec<UserOrganisationSummary> = my_org_docs
                .into_iter()
                .filter_map(|org| {
                    let membership = org.members.iter().find(|m| m.user_id == actor.user_id)?;
                    Some(
                        crate::services::organisations::build_user_organisation_summary(
                            &org, membership,
                        ),
                    )
                })
                .collect();
            Ok::<_, AppError>(my_organisations)
        };

        let users_fut = async {
            if !can_read_users {
                return Ok::<_, AppError>(None);
            }
            let (
                total,
                active,
                disabled,
                locked,
                pending_verification,
                new_last_7_days,
                active_sessions,
            ) = tokio::try_join!(
                self.user_repo.count_all(),
                self.user_repo.count_by_status(AccountStatus::Active),
                self.user_repo.count_by_status(AccountStatus::Disabled),
                self.user_repo.count_by_status(AccountStatus::Locked),
                self.user_repo
                    .count_by_status(AccountStatus::PendingVerification),
                self.user_repo.count_created_since(since_7d),
                self.refresh_token_repo.count_active_all(),
            )?;
            Ok(Some(UserStats {
                total,
                active,
                disabled,
                locked,
                pending_verification,
                new_last_7_days,
                active_sessions,
            }))
        };

        let roles_fut = async {
            if !can_read_roles {
                return Ok::<_, AppError>(None);
            }
            let role_filter = RoleFilter {
                search: None,
                skip: 0,
                limit: 200,
                sort_by: "name".to_string(),
                sort_order: Some(SortOrder::Asc),
            };
            let (total, system, (mut role_docs, _), role_user_counts) = tokio::try_join!(
                self.role_repo.count_all(),
                self.role_repo.count_by_system(true),
                self.role_repo.find_all(&role_filter),
                async {
                    if can_read_users {
                        Ok::<_, AppError>(Some(self.user_repo.count_by_roles().await?))
                    } else {
                        Ok(None)
                    }
                },
            )?;
            // Ensure heavily assigned roles beyond alphabetical index 200 are still included.
            if let Some(ref counts) = role_user_counts {
                let loaded_ids: std::collections::HashSet<_> =
                    role_docs.iter().map(|r| r.id).collect();
                let mut top_missing: Vec<(_, u64)> = counts
                    .iter()
                    .filter(|(id, _)| !loaded_ids.contains(id))
                    .map(|(&id, &cnt)| (id, cnt))
                    .collect();
                top_missing.sort_by_key(|a| std::cmp::Reverse(a.1));
                let missing_ids: Vec<_> = top_missing
                    .into_iter()
                    .take(MAX_DASHBOARD_ROLES as usize)
                    .map(|(id, _)| id)
                    .collect();
                if !missing_ids.is_empty() {
                    let extra_roles = self.role_repo.find_by_ids(&missing_ids).await?;
                    role_docs.extend(extra_roles);
                }
            }
            let custom = total.saturating_sub(system);

            let mut distribution: Vec<RoleDistributionItem> = role_docs
                .into_iter()
                .map(|role| {
                    let user_count = role_user_counts
                        .as_ref()
                        .map(|counts| counts.get(&role.id).copied().unwrap_or(0));
                    RoleDistributionItem {
                        id: role.id.to_hex(),
                        name: role.name,
                        is_system: role.is_system,
                        permission_count: role.permissions.len() as u64,
                        user_count,
                    }
                })
                .collect();

            distribution.sort_by(|a, b| {
                b.user_count
                    .unwrap_or(0)
                    .cmp(&a.user_count.unwrap_or(0))
                    .then_with(|| b.permission_count.cmp(&a.permission_count))
                    .then_with(|| a.name.cmp(&b.name))
            });
            distribution.truncate(MAX_DASHBOARD_ROLES as usize);

            Ok(Some(RoleStats {
                total,
                system,
                custom,
                distribution,
            }))
        };

        let permissions_fut = async {
            if !can_read_permissions {
                return Ok::<_, AppError>(None);
            }
            let (total, system, raw_by_resource) = tokio::try_join!(
                self.permission_repo.count_all(),
                self.permission_repo.count_by_system(true),
                self.permission_repo.count_by_resource(),
            )?;
            let custom = total.saturating_sub(system);
            let by_resource = raw_by_resource
                .into_iter()
                .map(|(resource, count)| ResourceCountItem { resource, count })
                .collect();

            Ok(Some(PermissionStats {
                total,
                system,
                custom,
                by_resource,
            }))
        };

        let organisations_fut = async {
            if !can_read_organisations {
                return Ok::<_, AppError>(None);
            }
            let (total, new_last_7_days, membership_counts, largest_docs) = tokio::try_join!(
                self.organisation_repo.count_all(),
                self.organisation_repo.count_created_since(since_7d),
                self.organisation_repo.membership_counts(),
                self.organisation_repo
                    .find_largest(MAX_DASHBOARD_ORGANISATIONS),
            )?;
            let largest_organisations = largest_docs
                .into_iter()
                .map(|org| {
                    let member_count = org.members.len() as u64;
                    let active_member_count = org
                        .members
                        .iter()
                        .filter(|m| m.status == OrganisationMemberStatus::Active)
                        .count() as u64;
                    OrganisationSizeItem {
                        id: org.id.to_hex(),
                        name: org.name,
                        member_count,
                        active_member_count,
                    }
                })
                .collect();

            Ok(Some(OrganisationStats {
                total,
                new_last_7_days,
                total_memberships: membership_counts.total,
                active_memberships: membership_counts.active,
                invited_memberships: membership_counts.invited,
                suspended_memberships: membership_counts.suspended,
                largest_organisations,
            }))
        };

        let audit_fut = async {
            if !can_read_audit {
                return Ok::<_, AppError>(None);
            }
            let today_utc = now.date_naive();
            let series_start_date = today_utc - Duration::days(ACTIVITY_WINDOW_DAYS - 1);
            let series_since = series_start_date
                .and_hms_opt(0, 0, 0)
                .map(|dt| BsonDateTime::from_millis(dt.and_utc().timestamp_millis()))
                .unwrap_or(since_7d);

            let recent_audit_filter = AuditLogFilter {
                skip: 0,
                limit: MAX_RECENT_AUDIT_EVENTS,
                sort_order: Some(SortOrder::Desc),
                ..Default::default()
            };
            let (
                total,
                events_last_24h,
                events_last_7d,
                failed_logins_last_24h,
                token_reuse_alerts_last_24h,
                token_reuse_alerts_last_7d,
                raw_buckets,
                raw_by_resource_type,
                (recent_docs, _),
            ) = tokio::try_join!(
                self.audit_repo.count_all(),
                self.audit_repo.count_since(since_24h),
                self.audit_repo.count_since(since_7d),
                self.audit_repo
                    .count_action_since("auth.login_failed", since_24h),
                self.audit_repo
                    .count_action_since("auth.refresh_token_reused", since_24h),
                self.audit_repo
                    .count_action_since("auth.refresh_token_reused", since_7d),
                self.audit_repo.aggregate_daily_activity(series_since),
                self.audit_repo.count_by_resource_type_since(since_7d),
                self.audit_repo.find_all(&recent_audit_filter),
            )?;

            let latest_token_reuse_at = if token_reuse_alerts_last_24h > 0 {
                let (latest, _) = self
                    .audit_repo
                    .find_all(&AuditLogFilter {
                        action: Some("auth.refresh_token_reused".to_string()),
                        skip: 0,
                        limit: 1,
                        sort_order: Some(SortOrder::Desc),
                        ..Default::default()
                    })
                    .await?;
                latest
                    .first()
                    .map(|entry| bson_dt_to_chrono(entry.created_at))
            } else {
                None
            };

            let bucket_map: HashMap<String, _> = raw_buckets
                .into_iter()
                .map(|b| (b.date.clone(), b))
                .collect();

            let mut daily_activity = Vec::with_capacity(ACTIVITY_WINDOW_DAYS as usize);
            for offset in 0..ACTIVITY_WINDOW_DAYS {
                let day = series_start_date + Duration::days(offset);
                let key = day.format("%Y-%m-%d").to_string();
                if let Some(bucket) = bucket_map.get(&key) {
                    daily_activity.push(DailyActivityPoint {
                        date: key,
                        total: bucket.total,
                        auth_success: bucket.auth_success,
                        auth_failed: bucket.auth_failed,
                        admin_changes: bucket.admin_changes,
                    });
                } else {
                    daily_activity.push(DailyActivityPoint {
                        date: key,
                        total: 0,
                        auth_success: 0,
                        auth_failed: 0,
                        admin_changes: 0,
                    });
                }
            }

            let by_resource_type = raw_by_resource_type
                .into_iter()
                .map(|(resource, count)| ResourceCountItem { resource, count })
                .collect();

            let recent_events = recent_docs
                .into_iter()
                .map(|entry| RecentAuditEvent {
                    id: entry.id.to_hex(),
                    action: entry.action,
                    resource_type: entry.resource_type,
                    resource_name: entry.resource_name,
                    actor_email: entry.actor_email,
                    summary: entry.summary,
                    created_at: bson_dt_to_chrono(entry.created_at),
                })
                .collect();

            Ok(Some(AuditStats {
                total,
                events_last_24h,
                events_last_7d,
                failed_logins_last_24h,
                token_reuse_alerts_last_24h,
                token_reuse_alerts_last_7d,
                latest_token_reuse_at,
                daily_activity,
                by_resource_type,
                recent_events,
            }))
        };

        let (my_active_sessions, my_organisations, users, roles, permissions, organisations, audit) =
            tokio::try_join!(
                my_sessions_fut,
                my_orgs_fut,
                users_fut,
                roles_fut,
                permissions_fut,
                organisations_fut,
                audit_fut,
            )?;

        Ok(DashboardStatsResponse {
            my_active_sessions,
            my_organisations,
            users,
            roles,
            permissions,
            organisations,
            audit,
        })
    }
}
