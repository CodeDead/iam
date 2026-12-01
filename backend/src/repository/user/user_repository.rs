use std::{collections::HashMap, time::Duration};

use async_trait::async_trait;
use futures_util::TryStreamExt;
use mongodb::{
    Collection, Database,
    bson::{Bson, DateTime as BsonDateTime, Document, doc, oid::ObjectId},
    options::{
        AggregateOptions, CountOptions, FindOneAndUpdateOptions, FindOptions, ReturnDocument,
    },
};

use crate::{
    common::{errors::AppError, pagination::SortOrder},
    repository::{
        permission::permission_repository::regex_escape,
        user::dao::user::{AccountStatus, User},
    },
};

pub const USERS_COLLECTION: &str = "users";

/// Field-granular profile update patch.
/// `None` leaves the stored field untouched; `Some(None)` clears it to null;
/// `Some(Some(val))` updates it to `val`.
#[derive(Debug, Clone, Default)]
pub struct UserProfilePatch {
    pub phone: Option<Option<String>>,
    pub job_title: Option<Option<String>>,
    pub department: Option<Option<String>>,
    pub bio: Option<Option<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct UserFilter {
    pub search: Option<String>,
    pub status: Option<AccountStatus>,
    pub skip: u64,
    pub limit: u64,
    pub sort_by: String,
    pub sort_order: Option<SortOrder>,
}

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn create(&self, user: &User) -> Result<User, AppError>;
    async fn find_by_id(&self, id: ObjectId) -> Result<Option<User>, AppError>;
    async fn find_by_ids(&self, ids: &[ObjectId]) -> Result<Vec<User>, AppError>;
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, AppError>;
    async fn find_by_role_id(&self, role_id: ObjectId) -> Result<Vec<User>, AppError>;
    async fn find_all(&self, filter: &UserFilter) -> Result<(Vec<User>, u64), AppError>;
    #[cfg(any(test, feature = "test-utils"))]
    async fn update(&self, user: &User) -> Result<User, AppError>;
    #[allow(clippy::too_many_arguments)]
    async fn update_profile_fields(
        &self,
        id: ObjectId,
        expected_token_version: Option<u64>,
        first_name: Option<String>,
        last_name: Option<String>,
        email: Option<String>,
        require_email_verification: bool,
        profile: Option<UserProfilePatch>,
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError>;
    #[allow(clippy::too_many_arguments)]
    async fn update_admin_fields(
        &self,
        id: ObjectId,
        first_name: Option<String>,
        last_name: Option<String>,
        email: Option<String>,
        email_verified: Option<bool>,
        status: Option<AccountStatus>,
        bump_token_version: bool,
        profile: Option<UserProfilePatch>,
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError>;
    async fn update_status(
        &self,
        id: ObjectId,
        status: AccountStatus,
        bump_token_version: bool,
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError>;
    async fn update_roles(
        &self,
        id: ObjectId,
        roles: &[ObjectId],
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError>;
    async fn increment_token_version(
        &self,
        id: ObjectId,
        now: BsonDateTime,
    ) -> Result<bool, AppError>;
    async fn record_login(
        &self,
        id: ObjectId,
        expected_token_version: u64,
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError>;
    async fn record_failed_login(
        &self,
        id: ObjectId,
        now: BsonDateTime,
        max_attempts: u32,
        lockout_until: BsonDateTime,
    ) -> Result<Option<User>, AppError>;
    async fn update_password(
        &self,
        id: ObjectId,
        expected_token_version: u64,
        password_hash: &str,
        now: BsonDateTime,
    ) -> Result<bool, AppError>;
    async fn delete(&self, id: ObjectId) -> Result<bool, AppError>;
    async fn delete_if_active(
        &self,
        id: ObjectId,
        expected_token_version: u64,
        now: BsonDateTime,
    ) -> Result<bool, AppError>;
    async fn remove_role_from_all_users(
        &self,
        role_id: ObjectId,
        fallback_role_id: Option<ObjectId>,
    ) -> Result<(), AppError>;
    async fn count_users_with_only_role(&self, role_id: ObjectId) -> Result<u64, AppError>;
    async fn count_active_users_with_role(&self, role_id: ObjectId) -> Result<u64, AppError>;
    async fn count_by_role_id(&self, role_id: ObjectId) -> Result<u64, AppError>;
    async fn count_by_roles(&self) -> Result<HashMap<ObjectId, u64>, AppError>;
    async fn count_all(&self) -> Result<u64, AppError>;
    async fn count_by_status(&self, status: AccountStatus) -> Result<u64, AppError>;
    async fn count_created_since(&self, since: BsonDateTime) -> Result<u64, AppError>;
}

pub struct MongoUserRepository {
    collection: Collection<User>,
}

impl MongoUserRepository {
    pub fn new(db: &Database) -> Self {
        Self {
            collection: db.collection(USERS_COLLECTION),
        }
    }
}

#[async_trait]
impl UserRepository for MongoUserRepository {
    async fn create(&self, user: &User) -> Result<User, AppError> {
        self.collection.insert_one(user).await?;
        Ok(user.clone())
    }

    async fn find_by_id(&self, id: ObjectId) -> Result<Option<User>, AppError> {
        Ok(self.collection.find_one(doc! { "_id": id }).await?)
    }

    async fn find_by_ids(&self, ids: &[ObjectId]) -> Result<Vec<User>, AppError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let options = FindOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        let cursor = self
            .collection
            .find(doc! { "_id": { "$in": ids } })
            .with_options(options)
            .await?;
        let users: Vec<User> = cursor.try_collect().await?;
        Ok(users)
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
        Ok(self.collection.find_one(doc! { "email": email }).await?)
    }

    async fn find_by_role_id(&self, role_id: ObjectId) -> Result<Vec<User>, AppError> {
        let options = FindOptions::builder()
            .sort(doc! { "created_at": -1 })
            .limit(500)
            .max_time(Duration::from_secs(10))
            .build();
        let cursor = self
            .collection
            .find(doc! { "roles": role_id })
            .with_options(options)
            .await?;
        let users: Vec<User> = cursor.try_collect().await?;
        Ok(users)
    }

    async fn find_all(&self, filter: &UserFilter) -> Result<(Vec<User>, u64), AppError> {
        let query = build_user_filter_query(filter);
        let query_timeout = Duration::from_secs(10);

        let count_opts = CountOptions::builder().max_time(query_timeout).build();
        let total = self
            .collection
            .count_documents(query.clone())
            .with_options(count_opts)
            .await?;
        let sort_field = match filter.sort_by.as_str() {
            "first_name" | "last_name" | "email" | "status" | "created_at" | "updated_at"
            | "last_login_at" => filter.sort_by.as_str(),
            _ => "created_at",
        };
        let sort_dir = filter.sort_order.unwrap_or(SortOrder::Desc).as_mongo_dir();
        let limit = i64::try_from(filter.limit).unwrap_or(100);

        let options = FindOptions::builder()
            .skip(filter.skip)
            .limit(limit)
            .sort(doc! { sort_field: sort_dir })
            .max_time(query_timeout)
            .build();

        let cursor = self.collection.find(query).with_options(options).await?;
        let items: Vec<User> = cursor.try_collect().await?;
        Ok((items, total))
    }

    #[cfg(any(test, feature = "test-utils"))]
    async fn update(&self, user: &User) -> Result<User, AppError> {
        let res = self
            .collection
            .replace_one(doc! { "_id": user.id }, user)
            .await?;
        if res.matched_count == 0 {
            return Err(AppError::not_found("USER_NOT_FOUND", "User not found"));
        }
        Ok(user.clone())
    }

    async fn update_profile_fields(
        &self,
        id: ObjectId,
        expected_token_version: Option<u64>,
        first_name: Option<String>,
        last_name: Option<String>,
        email: Option<String>,
        require_email_verification: bool,
        profile: Option<UserProfilePatch>,
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError> {
        let mut set_doc = doc! { "updated_at": now };
        let email_changed = email.is_some();
        if let Some(first_name) = first_name {
            set_doc.insert("first_name", first_name);
        }
        if let Some(last_name) = last_name {
            set_doc.insert("last_name", last_name);
        }
        if let Some(email) = email {
            set_doc.insert("email", email);
            set_doc.insert("email_verified", false);
            set_doc.insert("failed_login_attempts", 0_i32);
            set_doc.insert("locked_until", Bson::Null);
            if require_email_verification {
                set_doc.insert("status", AccountStatus::PendingVerification.as_str());
            }
        }
        if let Some(patch) = profile {
            apply_profile_patch_to_set_doc(&mut set_doc, patch);
        }

        let mut update_doc = doc! { "$set": set_doc };
        if email_changed {
            update_doc.insert("$inc", doc! { "token_version": 1_i64 });
        }

        let filter = if let Some(expected_tv) = expected_token_version {
            active_unlocked_version_filter(id, expected_tv, now)
        } else {
            doc! { "_id": id, "status": AccountStatus::Active.as_str() }
        };

        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let updated = self
            .collection
            .find_one_and_update(filter, update_doc)
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn update_admin_fields(
        &self,
        id: ObjectId,
        first_name: Option<String>,
        last_name: Option<String>,
        email: Option<String>,
        email_verified: Option<bool>,
        status: Option<AccountStatus>,
        bump_token_version: bool,
        profile: Option<UserProfilePatch>,
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError> {
        let mut set_doc = doc! { "updated_at": now };
        if let Some(first_name) = first_name {
            set_doc.insert("first_name", first_name);
        }
        if let Some(last_name) = last_name {
            set_doc.insert("last_name", last_name);
        }
        if let Some(email) = email {
            set_doc.insert("email", email);
        }
        if let Some(email_verified) = email_verified {
            set_doc.insert("email_verified", email_verified);
        }
        if let Some(status) = status {
            set_doc.insert("status", status.as_str());
        }
        if let Some(patch) = profile {
            apply_profile_patch_to_set_doc(&mut set_doc, patch);
        }

        let mut update_doc = doc! { "$set": set_doc };
        if bump_token_version {
            update_doc.insert("$inc", doc! { "token_version": 1_i64 });
        }

        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let updated = self
            .collection
            .find_one_and_update(doc! { "_id": id }, update_doc)
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn update_status(
        &self,
        id: ObjectId,
        status: AccountStatus,
        bump_token_version: bool,
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError> {
        let mut set_doc = doc! {
            "status": status.as_str(),
            "updated_at": now,
        };
        if status == AccountStatus::Active {
            set_doc.insert("failed_login_attempts", 0_i32);
            set_doc.insert("locked_until", mongodb::bson::Bson::Null);
        }
        let mut update_doc = doc! { "$set": set_doc };
        if bump_token_version {
            update_doc.insert("$inc", doc! { "token_version": 1_i64 });
        }
        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let updated = self
            .collection
            .find_one_and_update(doc! { "_id": id }, update_doc)
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn update_roles(
        &self,
        id: ObjectId,
        roles: &[ObjectId],
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError> {
        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let updated = self
            .collection
            .find_one_and_update(
                doc! { "_id": id },
                doc! {
                    "$set": {
                        "roles": roles,
                        "updated_at": now,
                    },
                    "$inc": { "token_version": 1_i64 },
                },
            )
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn increment_token_version(
        &self,
        id: ObjectId,
        now: BsonDateTime,
    ) -> Result<bool, AppError> {
        let res = self
            .collection
            .update_one(
                doc! { "_id": id },
                doc! {
                    "$inc": { "token_version": 1_i64 },
                    "$set": { "updated_at": now },
                },
            )
            .await?;
        Ok(res.matched_count > 0)
    }

    async fn record_login(
        &self,
        id: ObjectId,
        expected_token_version: u64,
        now: BsonDateTime,
    ) -> Result<Option<User>, AppError> {
        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let expected_tv_i64 = i64::try_from(expected_token_version).unwrap_or(i64::MAX);
        let filter = if expected_token_version == 0 {
            doc! {
                "_id": id,
                "status": AccountStatus::Active.as_str(),
                "$and": [
                    {
                        "$or": [
                            { "token_version": 0_i64 },
                            { "token_version": { "$exists": false } },
                        ]
                    },
                    {
                        "$or": [
                            { "locked_until": null },
                            { "locked_until": { "$exists": false } },
                            { "locked_until": { "$lte": now } },
                        ]
                    },
                ],
            }
        } else {
            doc! {
                "_id": id,
                "status": AccountStatus::Active.as_str(),
                "token_version": expected_tv_i64,
                "$or": [
                    { "locked_until": null },
                    { "locked_until": { "$exists": false } },
                    { "locked_until": { "$lte": now } },
                ],
            }
        };
        let mut set_doc = doc! {
            "last_login_at": now,
            "updated_at": now,
            "failed_login_attempts": 0_i32,
            "locked_until": Bson::Null,
        };
        if expected_token_version == 0 {
            set_doc.insert("token_version", 0_i64);
        }
        let updated = self
            .collection
            .find_one_and_update(filter, doc! { "$set": set_doc })
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn record_failed_login(
        &self,
        id: ObjectId,
        now: BsonDateTime,
        max_attempts: u32,
        lockout_until: BsonDateTime,
    ) -> Result<Option<User>, AppError> {
        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let max_attempts_i32 = i32::try_from(max_attempts).unwrap_or(i32::MAX);

        // Single atomic aggregation-pipeline update:
        // 1. If a previous temporary lockout has already expired (`locked_until != null && locked_until <= now`),
        //    reset the counter to 1 (instead of incrementing past `max_attempts` and re-locking on 1 mistake).
        // 2. Otherwise increment `failed_login_attempts` by 1.
        // 3. Set `locked_until` only when the computed attempt count reaches `max_attempts`, avoiding any
        //    two-step race against a concurrent valid login or admin unlock.
        let expired_lockout_cond = doc! {
            "$and": [
                { "$ne": [{ "$ifNull": ["$locked_until", mongodb::bson::Bson::Null] }, mongodb::bson::Bson::Null] },
                { "$lte": ["$locked_until", now] }
            ]
        };
        let next_attempts_expr = doc! {
            "$cond": {
                "if": expired_lockout_cond.clone(),
                "then": 1_i32,
                "else": { "$add": [{ "$ifNull": ["$failed_login_attempts", 0_i32] }, 1_i32] }
            }
        };
        let next_locked_until_expr = if max_attempts > 0 {
            doc! {
                "$cond": {
                    "if": { "$gte": ["$failed_login_attempts", max_attempts_i32] },
                    "then": lockout_until,
                    "else": {
                        "$cond": {
                            "if": expired_lockout_cond,
                            "then": mongodb::bson::Bson::Null,
                            "else": { "$ifNull": ["$locked_until", mongodb::bson::Bson::Null] }
                        }
                    }
                }
            }
        } else {
            doc! { "$ifNull": ["$locked_until", mongodb::bson::Bson::Null] }
        };

        let pipeline = vec![
            doc! {
                "$set": {
                    "failed_login_attempts": next_attempts_expr,
                    "updated_at": now,
                }
            },
            doc! {
                "$set": {
                    "locked_until": next_locked_until_expr,
                }
            },
        ];

        let updated = self
            .collection
            .find_one_and_update(doc! { "_id": id }, pipeline)
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn update_password(
        &self,
        id: ObjectId,
        expected_token_version: u64,
        password_hash: &str,
        now: BsonDateTime,
    ) -> Result<bool, AppError> {
        let filter = active_unlocked_version_filter(id, expected_token_version, now);
        let res = self
            .collection
            .update_one(
                filter,
                doc! {
                    "$set": {
                        "password_hash": password_hash,
                        "updated_at": now,
                        "failed_login_attempts": 0_i32,
                        "locked_until": Bson::Null,
                    },
                    "$inc": { "token_version": 1_i64 }
                },
            )
            .await?;
        Ok(res.matched_count > 0)
    }

    async fn delete(&self, id: ObjectId) -> Result<bool, AppError> {
        let res = self.collection.delete_one(doc! { "_id": id }).await?;
        Ok(res.deleted_count > 0)
    }

    async fn delete_if_active(
        &self,
        id: ObjectId,
        expected_token_version: u64,
        now: BsonDateTime,
    ) -> Result<bool, AppError> {
        let filter = active_unlocked_version_filter(id, expected_token_version, now);
        let res = self.collection.delete_one(filter).await?;
        Ok(res.deleted_count > 0)
    }

    async fn remove_role_from_all_users(
        &self,
        role_id: ObjectId,
        fallback_role_id: Option<ObjectId>,
    ) -> Result<(), AppError> {
        let now = BsonDateTime::now();
        // Use a single atomic pipeline update scoped strictly to users holding `role_id` so
        // unrelated zero-role accounts are never silently elevated to the fallback role.
        let filtered_roles = doc! {
            "$filter": {
                "input": { "$ifNull": ["$roles", []] },
                "as": "r",
                "cond": { "$ne": ["$$r", role_id] }
            }
        };
        let next_roles = if let Some(fallback_id) = fallback_role_id {
            doc! {
                "$cond": {
                    "if": { "$eq": [{ "$size": filtered_roles.clone() }, 0_i32] },
                    "then": [fallback_id],
                    "else": filtered_roles
                }
            }
        } else {
            filtered_roles
        };
        self.collection
            .update_many(
                doc! { "roles": role_id },
                vec![doc! {
                    "$set": {
                        "roles": next_roles,
                        "updated_at": now,
                    }
                }],
            )
            .await?;
        Ok(())
    }

    async fn count_users_with_only_role(&self, role_id: ObjectId) -> Result<u64, AppError> {
        let count = self
            .collection
            .count_documents(doc! {
                "roles": { "$size": 1, "$all": [role_id] }
            })
            .await?;
        Ok(count)
    }

    async fn count_active_users_with_role(&self, role_id: ObjectId) -> Result<u64, AppError> {
        let count = self
            .collection
            .count_documents(doc! {
                "roles": role_id,
                "status": AccountStatus::Active.as_str()
            })
            .await?;
        Ok(count)
    }

    async fn count_by_role_id(&self, role_id: ObjectId) -> Result<u64, AppError> {
        Ok(self
            .collection
            .count_documents(doc! { "roles": role_id })
            .await?)
    }

    async fn count_by_roles(&self) -> Result<HashMap<ObjectId, u64>, AppError> {
        let pipeline = vec![
            doc! { "$unwind": "$roles" },
            doc! { "$group": { "_id": "$roles", "count": { "$sum": 1 } } },
        ];
        let opts = AggregateOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        let cursor = self
            .collection
            .aggregate(pipeline)
            .with_options(opts)
            .await?;
        let docs: Vec<Document> = cursor.try_collect().await?;
        let mut counts = HashMap::with_capacity(docs.len());
        for d in docs {
            if let Ok(role_id) = d.get_object_id("_id") {
                let count = d
                    .get_i64("count")
                    .ok()
                    .and_then(|v| u64::try_from(v).ok())
                    .or_else(|| d.get_i32("count").ok().and_then(|v| u64::try_from(v).ok()))
                    .unwrap_or(0);
                counts.insert(role_id, count);
            }
        }
        Ok(counts)
    }

    async fn count_all(&self) -> Result<u64, AppError> {
        let opts = CountOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        Ok(self
            .collection
            .count_documents(doc! {})
            .with_options(opts)
            .await?)
    }

    async fn count_by_status(&self, status: AccountStatus) -> Result<u64, AppError> {
        let opts = CountOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        Ok(self
            .collection
            .count_documents(doc! { "status": status.as_str() })
            .with_options(opts)
            .await?)
    }

    async fn count_created_since(&self, since: BsonDateTime) -> Result<u64, AppError> {
        let opts = CountOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        Ok(self
            .collection
            .count_documents(doc! { "created_at": { "$gte": since } })
            .with_options(opts)
            .await?)
    }
}

fn active_unlocked_version_filter(
    id: ObjectId,
    expected_token_version: u64,
    now: BsonDateTime,
) -> Document {
    let expected_tv_i64 = i64::try_from(expected_token_version).unwrap_or(i64::MAX);
    if expected_token_version == 0 {
        doc! {
            "_id": id,
            "status": AccountStatus::Active.as_str(),
            "$and": [
                {
                    "$or": [
                        { "token_version": 0_i64 },
                        { "token_version": { "$exists": false } },
                    ]
                },
                {
                    "$or": [
                        { "locked_until": null },
                        { "locked_until": { "$exists": false } },
                        { "locked_until": { "$lte": now } },
                    ]
                },
            ],
        }
    } else {
        doc! {
            "_id": id,
            "status": AccountStatus::Active.as_str(),
            "token_version": expected_tv_i64,
            "$or": [
                { "locked_until": null },
                { "locked_until": { "$exists": false } },
                { "locked_until": { "$lte": now } },
            ],
        }
    }
}

const MAX_SEARCH_TERMS: usize = 10;

fn apply_profile_patch_to_set_doc(set_doc: &mut Document, patch: UserProfilePatch) {
    if let Some(phone) = patch.phone {
        set_doc.insert(
            "profile.phone",
            phone.map(Bson::String).unwrap_or(Bson::Null),
        );
    }
    if let Some(job_title) = patch.job_title {
        set_doc.insert(
            "profile.job_title",
            job_title.map(Bson::String).unwrap_or(Bson::Null),
        );
    }
    if let Some(department) = patch.department {
        set_doc.insert(
            "profile.department",
            department.map(Bson::String).unwrap_or(Bson::Null),
        );
    }
    if let Some(bio) = patch.bio {
        set_doc.insert("profile.bio", bio.map(Bson::String).unwrap_or(Bson::Null));
    }
}

pub(crate) fn build_user_filter_query(filter: &UserFilter) -> Document {
    let mut query = Document::new();
    if let Some(status) = filter.status {
        query.insert("status", status.as_str());
    }
    if let Some(ref search) = filter.search {
        let terms: Vec<&str> = search.split_whitespace().take(MAX_SEARCH_TERMS).collect();
        match terms.as_slice() {
            [] => {}
            [single] => {
                let escaped = regex_escape(single);
                query.insert(
                    "$or",
                    vec![
                        doc! { "email": { "$regex": &escaped, "$options": "i" } },
                        doc! { "first_name": { "$regex": &escaped, "$options": "i" } },
                        doc! { "last_name": { "$regex": &escaped, "$options": "i" } },
                    ],
                );
            }
            multi => {
                let term_clauses: Vec<Document> = multi
                    .iter()
                    .map(|term| {
                        let escaped = regex_escape(term);
                        doc! {
                            "$or": [
                                { "email": { "$regex": &escaped, "$options": "i" } },
                                { "first_name": { "$regex": &escaped, "$options": "i" } },
                                { "last_name": { "$regex": &escaped, "$options": "i" } },
                            ]
                        }
                    })
                    .collect();
                query.insert("$and", term_clauses);
            }
        }
    }
    query
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_multi_term_and_query_for_full_name_search() {
        let filter = UserFilter {
            search: Some("  John   Doe  ".to_string()),
            ..Default::default()
        };
        let query = build_user_filter_query(&filter);
        let and_clauses = query.get_array("$and").ok();
        assert_eq!(and_clauses.map(Vec::len), Some(2));
    }

    #[test]
    fn builds_single_or_query_for_single_term_search() {
        let filter = UserFilter {
            search: Some("John".to_string()),
            ..Default::default()
        };
        let query = build_user_filter_query(&filter);
        assert!(query.contains_key("$or"));
        assert!(!query.contains_key("$and"));
    }
}
