use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use mongodb::{
    Client, Collection, Database, IndexModel,
    bson::{DateTime as BsonDateTime, Document, doc},
    error::ErrorKind,
    options::{
        ClientOptions, Collation, CollationStrength, FindOneAndUpdateOptions, IndexOptions,
        ReturnDocument,
    },
};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    common::errors::AppError,
    config::settings::MongoDbSettings,
    repository::{
        audit::audit_log_repository::AUDIT_LOGS_COLLECTION,
        auth::refresh_token_repository::{
            REFRESH_TOKENS_COLLECTION, REVOKED_ACCESS_TOKENS_COLLECTION,
        },
        organisation::organisation_repository::ORGANISATIONS_COLLECTION,
        permission::permission_repository::PERMISSIONS_COLLECTION,
        role::role_repository::ROLES_COLLECTION,
        user::user_repository::USERS_COLLECTION,
    },
};

const READINESS_PING_CACHE_TTL: Duration = Duration::from_secs(1);
pub const SYSTEM_LOCKS_COLLECTION: &str = "system_locks";
pub const SYSTEM_METADATA_COLLECTION: &str = "system_metadata";
const DISTRIBUTED_LOCK_TTL_SECS: i64 = 15;
const DISTRIBUTED_LOCK_ACQUIRE_ATTEMPTS: usize = 60;
const DISTRIBUTED_LOCK_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Local + optional MongoDB-backed distributed lease mutex for serializing
/// security-critical invariants (such as last active Super Administrator checks)
/// across both single-process workers and multi-replica deployments.
#[derive(Clone)]
pub struct DistributedMutex {
    local: Arc<AsyncMutex<()>>,
    collection: Option<Collection<Document>>,
    lock_name: &'static str,
}

pub struct DistributedMutexGuard {
    _local: OwnedMutexGuard<()>,
    collection: Option<Collection<Document>>,
    lock_name: &'static str,
    owner: Option<String>,
}

impl DistributedMutex {
    pub fn in_process(lock_name: &'static str) -> Self {
        Self {
            local: Arc::new(AsyncMutex::new(())),
            collection: None,
            lock_name,
        }
    }

    pub fn with_mongodb(lock_name: &'static str, db: &Database) -> Self {
        Self {
            local: Arc::new(AsyncMutex::new(())),
            collection: Some(db.collection(SYSTEM_LOCKS_COLLECTION)),
            lock_name,
        }
    }

    pub async fn acquire(&self) -> Result<DistributedMutexGuard, AppError> {
        let local_guard = Arc::clone(&self.local).lock_owned().await;
        let Some(ref coll) = self.collection else {
            return Ok(DistributedMutexGuard {
                _local: local_guard,
                collection: None,
                lock_name: self.lock_name,
                owner: None,
            });
        };

        let owner = Uuid::new_v4().to_string();
        let options = FindOneAndUpdateOptions::builder()
            .upsert(true)
            .return_document(ReturnDocument::After)
            .max_time(Duration::from_secs(5))
            .build();
        for _ in 0..DISTRIBUTED_LOCK_ACQUIRE_ATTEMPTS {
            // Use a plain `_id` equality filter (MongoDB forbids `$expr` in upsert predicates)
            // with an aggregation-pipeline update using server time (`$$NOW` / `$dateAdd`) so
            // replica wall-clock skew cannot break mutual exclusion.
            let is_acquirable = doc! { "$not": [{ "$gt": ["$expires_at", "$$NOW"] }] };
            let lease_pipeline = vec![doc! {
                "$set": {
                    "owner": {
                        "$cond": {
                            "if": &is_acquirable,
                            "then": &owner,
                            "else": "$owner",
                        }
                    },
                    "expires_at": {
                        "$cond": {
                            "if": is_acquirable,
                            "then": {
                                "$dateAdd": {
                                    "startDate": "$$NOW",
                                    "unit": "second",
                                    "amount": DISTRIBUTED_LOCK_TTL_SECS,
                                }
                            },
                            "else": "$expires_at",
                        }
                    },
                }
            }];

            match coll
                .find_one_and_update(doc! { "_id": self.lock_name }, lease_pipeline)
                .with_options(options.clone())
                .await
            {
                Ok(Some(doc)) if doc.get_str("owner").ok() == Some(owner.as_str()) => {
                    return Ok(DistributedMutexGuard {
                        _local: local_guard,
                        collection: Some(coll.clone()),
                        lock_name: self.lock_name,
                        owner: Some(owner),
                    });
                }
                Ok(_) => {
                    tokio::time::sleep(DISTRIBUTED_LOCK_RETRY_DELAY).await;
                }
                Err(err) if is_duplicate_key_error(&err) => {
                    tokio::time::sleep(DISTRIBUTED_LOCK_RETRY_DELAY).await;
                }
                Err(err) => return Err(err.into()),
            }
        }

        Err(AppError::service_unavailable(
            "LOCK_CONTENTION",
            "A conflicting administrative operation is in progress; please retry shortly",
        ))
    }
}

impl DistributedMutexGuard {
    pub async fn release(mut self) {
        if let (Some(coll), Some(owner)) = (self.collection.take(), self.owner.take())
            && let Err(err) = coll
                .delete_one(doc! { "_id": self.lock_name, "owner": owner })
                .await
        {
            warn!(
                lock_name = self.lock_name,
                error = %err,
                "Failed to release distributed lock lease"
            );
        }
    }
}

impl Drop for DistributedMutexGuard {
    fn drop(&mut self) {
        if let (Some(coll), Some(owner)) = (self.collection.take(), self.owner.take()) {
            let lock_name = self.lock_name;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Err(err) = coll
                        .delete_one(doc! { "_id": lock_name, "owner": owner })
                        .await
                    {
                        warn!(
                            lock_name,
                            error = %err,
                            "Best-effort distributed lock release failed on drop"
                        );
                    }
                });
            }
        }
    }
}

fn is_duplicate_key_error(err: &mongodb::error::Error) -> bool {
    match *err.kind {
        ErrorKind::Write(mongodb::error::WriteFailure::WriteError(ref w)) => w.code == 11000,
        ErrorKind::Command(ref c) => c.code == 11000,
        _ => false,
    }
}

fn is_index_not_found_error(err: &mongodb::error::Error) -> bool {
    matches!(*err.kind, ErrorKind::Command(ref c) if c.code == 27)
}

fn is_index_options_conflict_error(err: &mongodb::error::Error) -> bool {
    matches!(*err.kind, ErrorKind::Command(ref c) if c.code == 85 || c.code == 86)
}

#[derive(Clone)]
pub struct MongoDb {
    pub client: Client,
    pub database: Database,
    pub supports_transactions: bool,
    last_ping: Arc<AsyncMutex<Option<(Instant, bool)>>>,
}

impl MongoDb {
    pub async fn connect(
        settings: &MongoDbSettings,
        audit_log_retention_days: u64,
        revoked_token_retention_seconds: u64,
    ) -> Result<Self, AppError> {
        let mut client_options = ClientOptions::parse(&settings.uri).await?;
        client_options.max_pool_size = Some(settings.max_pool_size);
        client_options.min_pool_size = Some(settings.min_pool_size);
        client_options.connect_timeout = Some(Duration::from_secs(5));
        client_options.server_selection_timeout = Some(Duration::from_secs(5));
        client_options.app_name = Some("auth-backend".to_string());

        let client = Client::with_options(client_options)?;
        let database = client.database(&settings.database);

        database.run_command(doc! { "ping": 1 }).await?;
        info!(database = %settings.database, "Connected to MongoDB");

        let supports_transactions = detect_transaction_support(&client).await;
        if supports_transactions {
            info!(
                "MongoDB replica set / sharded cluster detected: multi-document transactions enabled"
            );
        } else {
            warn!(
                "MongoDB standalone deployment detected: multi-document transactions unavailable; configure a replica set for production"
            );
        }

        let mongo = Self {
            client,
            database,
            supports_transactions,
            last_ping: Arc::new(AsyncMutex::new(Some((Instant::now(), true)))),
        };
        mongo
            .ensure_indexes(audit_log_retention_days, revoked_token_retention_seconds)
            .await?;
        Ok(mongo)
    }

    pub async fn ping(&self) -> Result<(), AppError> {
        self.database.run_command(doc! { "ping": 1 }).await?;
        Ok(())
    }

    /// Cached readiness ping (1s TTL) serialized under an async mutex so concurrent
    /// `/health/ready` requests cannot stampede MongoDB during outages.
    pub async fn ping_cached(&self) -> Result<(), AppError> {
        let mut guard = self.last_ping.lock().await;
        let now = Instant::now();
        if let Some((checked_at, ok)) = *guard
            && now.duration_since(checked_at) < READINESS_PING_CACHE_TTL
        {
            return if ok {
                Ok(())
            } else {
                Err(AppError::service_unavailable(
                    "DATABASE_UNAVAILABLE",
                    "Database readiness check failed",
                ))
            };
        }

        let res = self.ping().await;
        let ok = res.is_ok();
        *guard = Some((Instant::now(), ok));
        res
    }

    pub async fn ensure_indexes(
        &self,
        audit_log_retention_days: u64,
        revoked_token_retention_seconds: u64,
    ) -> Result<(), AppError> {
        // Users collection indexes
        let users = self.database.collection::<Document>(USERS_COLLECTION);
        users
            .create_indexes(vec![
                IndexModel::builder()
                    .keys(doc! { "email": 1 })
                    .options(
                        IndexOptions::builder()
                            .unique(true)
                            .name("email_unique".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "status": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("status_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "roles": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("roles_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "roles": 1, "status": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("roles_status_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "created_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("created_at_desc".to_string())
                            .build(),
                    )
                    .build(),
            ])
            .await?;

        // Roles collection indexes
        let roles = self.database.collection::<Document>(ROLES_COLLECTION);
        let role_name_unique_index = IndexModel::builder()
            .keys(doc! { "name": 1 })
            .options(
                IndexOptions::builder()
                    .unique(true)
                    .collation(case_insensitive_collation())
                    .name("role_name_unique".to_string())
                    .build(),
            )
            .build();
        if let Err(err) = roles.create_index(role_name_unique_index.clone()).await {
            if is_index_options_conflict_error(&err) {
                info!("Migrating roles.role_name_unique index to case-insensitive collation");
                if let Err(drop_err) = roles.drop_index("role_name_unique").await
                    && !is_index_not_found_error(&drop_err)
                {
                    return Err(drop_err.into());
                }
                roles
                    .create_index(role_name_unique_index)
                    .await
                    .map_err(|create_err| {
                        if is_duplicate_key_error(&create_err) {
                            AppError::internal(
                                "Cannot migrate roles.role_name_unique to case-insensitive collation because duplicate role names differing only by case exist; deduplicate the roles collection and restart",
                            )
                        } else {
                            create_err.into()
                        }
                    })?;
            } else if is_duplicate_key_error(&err) {
                return Err(AppError::internal(
                    "Cannot create case-insensitive roles.role_name_unique index because duplicate role names differing only by case exist; deduplicate the roles collection and restart",
                ));
            } else {
                return Err(err.into());
            }
        }
        roles
            .create_indexes(vec![
                IndexModel::builder()
                    .keys(doc! { "permissions": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("permissions_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "is_system": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("is_system_idx".to_string())
                            .build(),
                    )
                    .build(),
            ])
            .await?;

        // Permissions collection indexes
        let permissions = self.database.collection::<Document>(PERMISSIONS_COLLECTION);
        permissions
            .create_indexes(vec![
                IndexModel::builder()
                    .keys(doc! { "name": 1 })
                    .options(
                        IndexOptions::builder()
                            .unique(true)
                            .name("permission_name_unique".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "resource": 1, "action": 1 })
                    .options(
                        IndexOptions::builder()
                            .unique(true)
                            .name("resource_action_unique".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "is_system": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("perm_is_system_idx".to_string())
                            .build(),
                    )
                    .build(),
            ])
            .await?;

        // Refresh tokens collection indexes (including TTL index for automatic expiration)
        let refresh_tokens = self
            .database
            .collection::<Document>(REFRESH_TOKENS_COLLECTION);
        refresh_tokens
            .create_indexes(vec![
                IndexModel::builder()
                    .keys(doc! { "token_hash": 1 })
                    .options(
                        IndexOptions::builder()
                            .unique(true)
                            .name("token_hash_unique".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "user_id": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("user_id_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "family_id": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("family_id_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "family_id": 1, "revoked_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("family_revoked_at_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "user_id": 1, "revoked_at": 1, "expires_at": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("user_active_tokens_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "revoked_at": 1, "expires_at": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("active_tokens_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "expires_at": 1 })
                    .options(
                        IndexOptions::builder()
                            .expire_after(Duration::from_secs(0))
                            .name("expires_at_ttl".to_string())
                            .build(),
                    )
                    .build(),
            ])
            .await?;

        if revoked_token_retention_seconds > 0 {
            let ttl_index = IndexModel::builder()
                .keys(doc! { "revoked_at": 1 })
                .options(
                    IndexOptions::builder()
                        .expire_after(Duration::from_secs(revoked_token_retention_seconds))
                        .name("revoked_at_ttl".to_string())
                        .build(),
                )
                .build();

            if let Err(err) = refresh_tokens.create_index(ttl_index).await {
                let expire_i64 = i64::try_from(revoked_token_retention_seconds).unwrap_or(i64::MAX);
                let coll_mod = self
                    .database
                    .run_command(doc! {
                        "collMod": REFRESH_TOKENS_COLLECTION,
                        "index": {
                            "name": "revoked_at_ttl",
                            "expireAfterSeconds": expire_i64,
                        }
                    })
                    .await;
                if let Err(mod_err) = coll_mod {
                    warn!(
                        create_error = %err,
                        coll_mod_error = %mod_err,
                        "Failed to create or update refresh_tokens revoked_at TTL index"
                    );
                }
            }
        } else if let Err(err) = refresh_tokens.drop_index("revoked_at_ttl").await
            && !is_index_not_found_error(&err)
        {
            warn!(
                error = %err,
                "Failed to drop refresh_tokens revoked_at_ttl index"
            );
        }

        // System distributed locks collection TTL index
        let system_locks = self
            .database
            .collection::<Document>(SYSTEM_LOCKS_COLLECTION);
        system_locks
            .create_index(
                IndexModel::builder()
                    .keys(doc! { "expires_at": 1 })
                    .options(
                        IndexOptions::builder()
                            .expire_after(Duration::from_secs(0))
                            .name("system_locks_expires_at_ttl".to_string())
                            .build(),
                    )
                    .build(),
            )
            .await?;

        // Revoked access token JTI denylist collection (auto-expires at JWT exp)
        let revoked_access_tokens = self
            .database
            .collection::<Document>(REVOKED_ACCESS_TOKENS_COLLECTION);
        revoked_access_tokens
            .create_indexes(vec![
                IndexModel::builder()
                    .keys(doc! { "jti": 1 })
                    .options(
                        IndexOptions::builder()
                            .unique(true)
                            .name("jti_unique".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "expires_at": 1 })
                    .options(
                        IndexOptions::builder()
                            .expire_after(Duration::from_secs(0))
                            .name("revoked_jti_expires_at_ttl".to_string())
                            .build(),
                    )
                    .build(),
            ])
            .await?;

        // Organisations collection indexes
        let organisations = self
            .database
            .collection::<Document>(ORGANISATIONS_COLLECTION);
        organisations
            .create_indexes(vec![
                IndexModel::builder()
                    .keys(doc! { "name": 1 })
                    .options(
                        IndexOptions::builder()
                            .unique(true)
                            .collation(case_insensitive_collation())
                            .name("org_name_unique".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "members.user_id": 1 })
                    .options(
                        IndexOptions::builder()
                            .name("org_members_user_id_idx".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "created_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("org_created_at_desc".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "updated_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("org_updated_at_desc".to_string())
                            .build(),
                    )
                    .build(),
            ])
            .await?;

        // Audit logs collection indexes
        let audit_logs = self.database.collection::<Document>(AUDIT_LOGS_COLLECTION);
        audit_logs
            .create_indexes(vec![
                IndexModel::builder()
                    .keys(doc! { "created_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("audit_created_at_desc".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "created_at": -1, "_id": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("audit_created_at_id_desc".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "actor_email": 1, "created_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("audit_actor_email_created_at".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "action": 1, "created_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("audit_action_created_at".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "resource_type": 1, "created_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("audit_resource_type_created_at".to_string())
                            .build(),
                    )
                    .build(),
                IndexModel::builder()
                    .keys(doc! { "actor_id": 1, "created_at": -1 })
                    .options(
                        IndexOptions::builder()
                            .name("audit_actor_id_created_at".to_string())
                            .build(),
                    )
                    .build(),
            ])
            .await?;

        if audit_log_retention_days > 0 {
            let expire_secs = audit_log_retention_days.saturating_mul(86_400);
            let ttl_index = IndexModel::builder()
                .keys(doc! { "created_at": 1 })
                .options(
                    IndexOptions::builder()
                        .expire_after(Duration::from_secs(expire_secs))
                        .name("audit_created_at_ttl".to_string())
                        .build(),
                )
                .build();

            if let Err(err) = audit_logs.create_index(ttl_index).await {
                let expire_i64 = i64::try_from(expire_secs).unwrap_or(i64::MAX);
                let coll_mod = self
                    .database
                    .run_command(doc! {
                        "collMod": AUDIT_LOGS_COLLECTION,
                        "index": {
                            "name": "audit_created_at_ttl",
                            "expireAfterSeconds": expire_i64,
                        }
                    })
                    .await;
                if let Err(mod_err) = coll_mod {
                    warn!(
                        create_error = %err,
                        coll_mod_error = %mod_err,
                        "Failed to create or update audit_logs TTL index"
                    );
                }
            }
        } else if let Err(err) = audit_logs.drop_index("audit_created_at_ttl").await
            && !is_index_not_found_error(&err)
        {
            warn!(
                error = %err,
                "Failed to drop audit_logs audit_created_at_ttl index"
            );
        }

        info!("MongoDB indexes verified");
        Ok(())
    }
}

pub fn case_insensitive_collation() -> Collation {
    Collation::builder()
        .locale("en")
        .strength(CollationStrength::Secondary)
        .build()
}

async fn detect_transaction_support(client: &Client) -> bool {
    let admin = client.database("admin");
    match admin.run_command(doc! { "hello": 1 }).await {
        Ok(doc) => doc.contains_key("setName") || doc.get_str("msg").ok() == Some("isdbgrid"),
        Err(_) => false,
    }
}

pub fn bson_dt_to_chrono(dt: BsonDateTime) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(dt.timestamp_millis()).unwrap_or_else(Utc::now)
}

pub fn chrono_to_bson_dt(dt: DateTime<Utc>) -> BsonDateTime {
    BsonDateTime::from_millis(dt.timestamp_millis())
}
