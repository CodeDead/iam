use std::time::Duration;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use mongodb::{
    Client, Collection, Database,
    bson::{Bson, DateTime as BsonDateTime, Document, doc, oid::ObjectId},
    error::{ErrorKind, TRANSIENT_TRANSACTION_ERROR},
    options::{CountOptions, FindOptions, UpdateOptions},
};
use tracing::warn;

use crate::{common::errors::AppError, repository::auth::dao::refresh_token::RefreshToken};

pub const REFRESH_TOKENS_COLLECTION: &str = "refresh_tokens";
pub const REVOKED_ACCESS_TOKENS_COLLECTION: &str = "revoked_access_tokens";

#[async_trait]
pub trait RefreshTokenRepository: Send + Sync {
    async fn create(&self, token: &RefreshToken) -> Result<(), AppError>;
    async fn find_by_hash(&self, token_hash: &str) -> Result<Option<RefreshToken>, AppError>;
    async fn rotate(
        &self,
        old_token_hash: &str,
        new_token: &RefreshToken,
    ) -> Result<bool, AppError>;
    async fn revoke_by_hash(&self, token_hash: &str) -> Result<(), AppError>;
    async fn revoke_family(&self, family_id: &str) -> Result<(), AppError>;
    async fn revoke_all_for_user(&self, user_id: ObjectId) -> Result<(), AppError>;
    async fn prune_revoked_in_family(
        &self,
        family_id: &str,
        keep_latest: usize,
    ) -> Result<(), AppError>;
    async fn delete_family(&self, family_id: &str) -> Result<(), AppError>;
    async fn delete_all_for_user(&self, user_id: ObjectId) -> Result<(), AppError>;
    async fn count_for_family(&self, family_id: &str) -> Result<u64, AppError>;
    async fn count_active_all(&self) -> Result<u64, AppError>;
    async fn count_active_for_user(&self, user_id: ObjectId) -> Result<u64, AppError>;
    async fn revoke_access_token_jti(
        &self,
        jti: &str,
        expires_at: BsonDateTime,
    ) -> Result<(), AppError>;
    async fn is_access_token_revoked(&self, jti: &str) -> Result<bool, AppError>;
    async fn is_access_token_or_session_revoked(
        &self,
        jti: &str,
        session_family_id: Option<&str>,
    ) -> Result<bool, AppError>;
}

pub struct MongoRefreshTokenRepository {
    client: Client,
    collection: Collection<RefreshToken>,
    revoked_jti_collection: Collection<Document>,
    supports_transactions: bool,
}

impl MongoRefreshTokenRepository {
    pub fn new(client: Client, db: &Database, supports_transactions: bool) -> Self {
        Self {
            client,
            collection: db.collection(REFRESH_TOKENS_COLLECTION),
            revoked_jti_collection: db.collection(REVOKED_ACCESS_TOKENS_COLLECTION),
            supports_transactions,
        }
    }
}

#[async_trait]
impl RefreshTokenRepository for MongoRefreshTokenRepository {
    async fn create(&self, token: &RefreshToken) -> Result<(), AppError> {
        self.collection.insert_one(token).await?;
        Ok(())
    }

    async fn find_by_hash(&self, token_hash: &str) -> Result<Option<RefreshToken>, AppError> {
        Ok(self
            .collection
            .find_one(doc! { "token_hash": token_hash })
            .await?)
    }

    async fn rotate(
        &self,
        old_token_hash: &str,
        new_token: &RefreshToken,
    ) -> Result<bool, AppError> {
        let now = BsonDateTime::now();

        if self.supports_transactions {
            let mut session = self.client.start_session().await?;
            if let Err(err) = session.start_transaction().await {
                warn!(error = %err, "Failed to start MongoDB transaction; falling back to sequential rotation");
            } else {
                let update_res = match self
                    .collection
                    .update_one(
                        doc! {
                            "token_hash": old_token_hash,
                            "revoked_at": null,
                        },
                        doc! {
                            "$set": {
                                "revoked_at": now,
                                "replaced_by_hash": &new_token.token_hash,
                            }
                        },
                    )
                    .session(&mut session)
                    .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        let _ = session.abort_transaction().await;
                        if is_write_conflict(&err) {
                            // Concurrent transaction contested the same refresh token.
                            return Ok(false);
                        }
                        return Err(err.into());
                    }
                };

                if update_res.modified_count == 0 {
                    let _ = session.abort_transaction().await;
                    return Ok(false);
                }

                if let Err(err) = self
                    .collection
                    .insert_one(new_token)
                    .session(&mut session)
                    .await
                {
                    let _ = session.abort_transaction().await;
                    if is_write_conflict(&err) {
                        return Ok(false);
                    }
                    return Err(err.into());
                }

                if let Err(err) = session.commit_transaction().await {
                    if is_write_conflict(&err) {
                        return Ok(false);
                    }
                    return Err(err.into());
                }
                return Ok(true);
            }
        }

        // Atomic conditional update ensures only one concurrent refresh can consume old_token_hash.
        let update_res = self
            .collection
            .update_one(
                doc! {
                    "token_hash": old_token_hash,
                    "revoked_at": null,
                },
                doc! {
                    "$set": {
                        "revoked_at": now,
                        "replaced_by_hash": &new_token.token_hash,
                    }
                },
            )
            .await?;

        if update_res.modified_count == 0 {
            return Ok(false);
        }

        if let Err(err) = self.collection.insert_one(new_token).await {
            // Best-effort compensating rollback so a transient insert failure on standalone
            // MongoDB does not leave old_token_hash marked as replaced (which would trigger
            // false-positive token-reuse remediation on retry).
            if let Err(rollback_err) = self
                .collection
                .update_one(
                    doc! {
                        "token_hash": old_token_hash,
                        "replaced_by_hash": &new_token.token_hash,
                    },
                    doc! {
                        "$set": {
                            "revoked_at": Bson::Null,
                            "replaced_by_hash": Bson::Null,
                        }
                    },
                )
                .await
            {
                warn!(
                    error = %rollback_err,
                    "Compensating refresh-token rollback failed after non-transactional insert error"
                );
            }
            return Err(err.into());
        }
        Ok(true)
    }

    async fn revoke_by_hash(&self, token_hash: &str) -> Result<(), AppError> {
        self.collection
            .update_one(
                doc! { "token_hash": token_hash, "revoked_at": null },
                doc! { "$set": { "revoked_at": BsonDateTime::now() } },
            )
            .await?;
        Ok(())
    }

    async fn revoke_family(&self, family_id: &str) -> Result<(), AppError> {
        self.collection
            .update_many(
                doc! { "family_id": family_id, "revoked_at": null },
                doc! { "$set": { "revoked_at": BsonDateTime::now() } },
            )
            .await?;
        Ok(())
    }

    async fn revoke_all_for_user(&self, user_id: ObjectId) -> Result<(), AppError> {
        self.collection
            .update_many(
                doc! { "user_id": user_id, "revoked_at": null },
                doc! { "$set": { "revoked_at": BsonDateTime::now() } },
            )
            .await?;
        Ok(())
    }

    async fn prune_revoked_in_family(
        &self,
        family_id: &str,
        keep_latest: usize,
    ) -> Result<(), AppError> {
        let skip = u64::try_from(keep_latest).unwrap_or(5);
        let options = FindOptions::builder()
            .sort(doc! { "revoked_at": -1, "_id": -1 })
            .skip(skip)
            .limit(1_000)
            .projection(doc! { "_id": 1 })
            .max_time(Duration::from_secs(10))
            .build();

        let cursor = self
            .collection
            .clone_with_type::<Document>()
            .find(doc! { "family_id": family_id, "revoked_at": { "$ne": null } })
            .with_options(options)
            .await?;

        let stale_ids: Vec<ObjectId> = cursor
            .try_collect::<Vec<Document>>()
            .await?
            .into_iter()
            .filter_map(|doc| doc.get_object_id("_id").ok())
            .collect();

        if !stale_ids.is_empty() {
            self.collection
                .delete_many(doc! { "_id": { "$in": stale_ids } })
                .await?;
        }
        Ok(())
    }

    async fn delete_family(&self, family_id: &str) -> Result<(), AppError> {
        self.collection
            .delete_many(doc! { "family_id": family_id })
            .await?;
        Ok(())
    }

    async fn delete_all_for_user(&self, user_id: ObjectId) -> Result<(), AppError> {
        self.collection
            .delete_many(doc! { "user_id": user_id })
            .await?;
        Ok(())
    }

    async fn count_for_family(&self, family_id: &str) -> Result<u64, AppError> {
        Ok(self
            .collection
            .count_documents(doc! { "family_id": family_id })
            .await?)
    }

    async fn count_active_all(&self) -> Result<u64, AppError> {
        let now = BsonDateTime::now();
        let opts = CountOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        Ok(self
            .collection
            .count_documents(doc! {
                "revoked_at": null,
                "expires_at": { "$gt": now }
            })
            .with_options(opts)
            .await?)
    }

    async fn count_active_for_user(&self, user_id: ObjectId) -> Result<u64, AppError> {
        let now = BsonDateTime::now();
        let opts = CountOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        Ok(self
            .collection
            .count_documents(doc! {
                "user_id": user_id,
                "revoked_at": null,
                "expires_at": { "$gt": now }
            })
            .with_options(opts)
            .await?)
    }

    async fn revoke_access_token_jti(
        &self,
        jti: &str,
        expires_at: BsonDateTime,
    ) -> Result<(), AppError> {
        let options = UpdateOptions::builder().upsert(true).build();
        self.revoked_jti_collection
            .update_one(
                doc! { "jti": jti },
                doc! {
                    "$setOnInsert": {
                        "jti": jti,
                        "expires_at": expires_at,
                        "revoked_at": BsonDateTime::now(),
                    }
                },
            )
            .with_options(options)
            .await?;
        Ok(())
    }

    async fn is_access_token_revoked(&self, jti: &str) -> Result<bool, AppError> {
        self.is_access_token_or_session_revoked(jti, None).await
    }

    async fn is_access_token_or_session_revoked(
        &self,
        jti: &str,
        session_family_id: Option<&str>,
    ) -> Result<bool, AppError> {
        // Query strictly by `jti` / `sid:{family_id}` (without `expires_at > now`) so revoked
        // tokens remain blocked throughout JWT validation leeway until MongoDB's TTL index removes them.
        let filter = if let Some(sid) = session_family_id {
            let sid_key = format!("sid:{sid}");
            doc! { "jti": { "$in": [jti, sid_key] } }
        } else {
            doc! { "jti": jti }
        };
        let found = self.revoked_jti_collection.find_one(filter).await?;
        Ok(found.is_some())
    }
}

fn is_write_conflict(err: &mongodb::error::Error) -> bool {
    matches!(*err.kind, ErrorKind::Command(ref cmd) if cmd.code == 112)
        || err.contains_label(TRANSIENT_TRANSACTION_ERROR)
}
