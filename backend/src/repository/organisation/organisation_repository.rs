use std::time::Duration;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use mongodb::{
    Collection, Database,
    bson::{DateTime as BsonDateTime, Document, doc, oid::ObjectId},
    options::{AggregateOptions, CountOptions, FindOptions},
};
use tracing::warn;

use crate::{
    common::{errors::AppError, pagination::SortOrder},
    database::mongodb::case_insensitive_collation,
    repository::{
        organisation::dao::organisation::{Organisation, OrganisationMemberStatus},
        permission::permission_repository::regex_escape,
    },
};

pub const ORGANISATIONS_COLLECTION: &str = "organisations";

#[derive(Debug, Clone, Default)]
pub struct OrganisationFilter {
    pub search: Option<String>,
    pub skip: u64,
    pub limit: u64,
    pub sort_by: String,
    pub sort_order: Option<SortOrder>,
}

#[derive(Debug, Clone, Default)]
pub struct OrganisationMembershipCounts {
    pub total: u64,
    pub active: u64,
    pub invited: u64,
    pub suspended: u64,
}

#[derive(Debug, Clone)]
pub struct OrganisationSizeSummary {
    pub id: ObjectId,
    pub name: String,
    pub member_count: u64,
    pub active_member_count: u64,
}

#[async_trait]
pub trait OrganisationRepository: Send + Sync {
    async fn create(&self, organisation: &Organisation) -> Result<Organisation, AppError>;
    async fn find_by_id(&self, id: ObjectId) -> Result<Option<Organisation>, AppError>;
    async fn find_by_name(&self, name: &str) -> Result<Option<Organisation>, AppError>;
    async fn find_by_member_user_id(
        &self,
        user_id: ObjectId,
    ) -> Result<Vec<Organisation>, AppError>;
    async fn count_active_owned_by_user(&self, user_id: ObjectId) -> Result<u64, AppError>;
    async fn find_active_owned_by_user(
        &self,
        user_id: ObjectId,
    ) -> Result<Vec<Organisation>, AppError>;
    async fn find_all(
        &self,
        filter: &OrganisationFilter,
    ) -> Result<(Vec<Organisation>, u64), AppError>;
    async fn update(&self, organisation: &Organisation) -> Result<Organisation, AppError>;
    async fn delete(&self, id: ObjectId) -> Result<bool, AppError>;
    async fn delete_if_version(
        &self,
        id: ObjectId,
        expected_version: u64,
    ) -> Result<bool, AppError>;
    async fn remove_member_from_all_organisations(&self, user_id: ObjectId)
    -> Result<(), AppError>;
    async fn remove_member_from_organisations_excluding(
        &self,
        user_id: ObjectId,
        excluded_org_ids: &[ObjectId],
    ) -> Result<(), AppError>;
    async fn count_all(&self) -> Result<u64, AppError>;
    async fn count_created_since(&self, since: BsonDateTime) -> Result<u64, AppError>;
    async fn membership_counts(&self) -> Result<OrganisationMembershipCounts, AppError>;
    async fn find_largest(&self, limit: u64) -> Result<Vec<OrganisationSizeSummary>, AppError>;
}

pub struct MongoOrganisationRepository {
    collection: Collection<Organisation>,
}

impl MongoOrganisationRepository {
    pub fn new(db: &Database) -> Self {
        Self {
            collection: db.collection(ORGANISATIONS_COLLECTION),
        }
    }
}

#[async_trait]
impl OrganisationRepository for MongoOrganisationRepository {
    async fn create(&self, organisation: &Organisation) -> Result<Organisation, AppError> {
        self.collection.insert_one(organisation).await?;
        Ok(organisation.clone())
    }

    async fn find_by_id(&self, id: ObjectId) -> Result<Option<Organisation>, AppError> {
        Ok(self.collection.find_one(doc! { "_id": id }).await?)
    }

    async fn find_by_name(&self, name: &str) -> Result<Option<Organisation>, AppError> {
        let trimmed = name.trim();
        Ok(self
            .collection
            .find_one(doc! { "name": trimmed })
            .collation(case_insensitive_collation())
            .await?)
    }

    async fn find_by_member_user_id(
        &self,
        user_id: ObjectId,
    ) -> Result<Vec<Organisation>, AppError> {
        let options = FindOptions::builder()
            .sort(doc! { "created_at": -1 })
            .limit(1000)
            .max_time(Duration::from_secs(10))
            .build();
        let cursor = self
            .collection
            .find(doc! { "members.user_id": user_id })
            .with_options(options)
            .await?;
        let items: Vec<Organisation> = cursor.try_collect().await?;
        Ok(items)
    }

    async fn count_active_owned_by_user(&self, user_id: ObjectId) -> Result<u64, AppError> {
        let opts = CountOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        let count = self
            .collection
            .count_documents(doc! {
                "members": {
                    "$elemMatch": {
                        "user_id": user_id,
                        "role": "owner",
                        "status": OrganisationMemberStatus::Active.as_str(),
                    }
                }
            })
            .with_options(opts)
            .await?;
        Ok(count)
    }

    async fn find_active_owned_by_user(
        &self,
        user_id: ObjectId,
    ) -> Result<Vec<Organisation>, AppError> {
        let options = FindOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        let cursor = self
            .collection
            .find(doc! {
                "members": {
                    "$elemMatch": {
                        "user_id": user_id,
                        "role": "owner",
                        "status": OrganisationMemberStatus::Active.as_str(),
                    }
                }
            })
            .with_options(options)
            .await?;
        let items: Vec<Organisation> = cursor.try_collect().await?;
        Ok(items)
    }

    async fn find_all(
        &self,
        filter: &OrganisationFilter,
    ) -> Result<(Vec<Organisation>, u64), AppError> {
        let mut query = Document::new();
        if let Some(ref search) = filter.search {
            let trimmed = search.trim();
            if !trimmed.is_empty() {
                let escaped = regex_escape(trimmed);
                query.insert("name", doc! { "$regex": escaped, "$options": "i" });
            }
        }

        let query_timeout = Duration::from_secs(10);
        let count_opts = CountOptions::builder().max_time(query_timeout).build();
        let total = self
            .collection
            .count_documents(query.clone())
            .with_options(count_opts)
            .await?;
        let sort_field = match filter.sort_by.as_str() {
            "name" | "created_at" | "updated_at" => filter.sort_by.as_str(),
            _ => "created_at",
        };
        let sort_dir = filter.sort_order.unwrap_or(SortOrder::Desc).as_mongo_dir();
        let limit = i64::try_from(filter.limit).unwrap_or(100);

        let options = if sort_field == "name" {
            FindOptions::builder()
                .skip(filter.skip)
                .limit(limit)
                .sort(doc! { sort_field: sort_dir })
                .collation(case_insensitive_collation())
                .max_time(query_timeout)
                .build()
        } else {
            FindOptions::builder()
                .skip(filter.skip)
                .limit(limit)
                .sort(doc! { sort_field: sort_dir })
                .max_time(query_timeout)
                .build()
        };

        let cursor = self.collection.find(query).with_options(options).await?;
        let items: Vec<Organisation> = cursor.try_collect().await?;
        Ok((items, total))
    }

    async fn update(&self, organisation: &Organisation) -> Result<Organisation, AppError> {
        let expected_version = organisation.version;
        let mut next = organisation.clone();
        next.version = expected_version.saturating_add(1);

        let expected_i64 = i64::try_from(expected_version).unwrap_or(i64::MAX);
        let filter = if expected_version == 0 {
            doc! {
                "_id": organisation.id,
                "$or": [
                    { "version": expected_i64 },
                    { "version": { "$exists": false } }
                ]
            }
        } else {
            doc! {
                "_id": organisation.id,
                "version": expected_i64
            }
        };

        let result = self.collection.replace_one(filter, &next).await?;
        if result.matched_count == 0 {
            return Err(AppError::conflict(
                "CONCURRENT_MODIFICATION",
                "Organisation was modified concurrently by another request; please retry",
            ));
        }
        Ok(next)
    }

    async fn delete(&self, id: ObjectId) -> Result<bool, AppError> {
        let res = self.collection.delete_one(doc! { "_id": id }).await?;
        Ok(res.deleted_count > 0)
    }

    async fn delete_if_version(
        &self,
        id: ObjectId,
        expected_version: u64,
    ) -> Result<bool, AppError> {
        let expected_i64 = i64::try_from(expected_version).unwrap_or(i64::MAX);
        let filter = if expected_version == 0 {
            doc! {
                "_id": id,
                "$or": [
                    { "version": expected_i64 },
                    { "version": { "$exists": false } }
                ]
            }
        } else {
            doc! {
                "_id": id,
                "version": expected_i64
            }
        };
        let res = self.collection.delete_one(filter).await?;
        Ok(res.deleted_count > 0)
    }

    async fn remove_member_from_all_organisations(
        &self,
        user_id: ObjectId,
    ) -> Result<(), AppError> {
        self.remove_member_from_organisations_excluding(user_id, &[])
            .await
    }

    async fn remove_member_from_organisations_excluding(
        &self,
        user_id: ObjectId,
        excluded_org_ids: &[ObjectId],
    ) -> Result<(), AppError> {
        let mut filter = doc! { "members.user_id": user_id };
        if !excluded_org_ids.is_empty() {
            filter.insert("_id", doc! { "$nin": excluded_org_ids });
        }
        self.collection
            .update_many(
                filter,
                doc! {
                    "$pull": { "members": { "user_id": user_id } },
                    "$set": { "updated_at": BsonDateTime::now() },
                    "$inc": { "version": 1 }
                },
            )
            .await?;
        Ok(())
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

    async fn membership_counts(&self) -> Result<OrganisationMembershipCounts, AppError> {
        let pipeline = vec![
            doc! { "$unwind": "$members" },
            doc! { "$group": { "_id": "$members.status", "count": { "$sum": 1 } } },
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
        let mut counts = OrganisationMembershipCounts::default();
        for d in docs {
            let count = d
                .get_i64("count")
                .ok()
                .and_then(|v| u64::try_from(v).ok())
                .or_else(|| d.get_i32("count").ok().and_then(|v| u64::try_from(v).ok()))
                .unwrap_or(0);
            counts.total = counts.total.saturating_add(count);
            if let Ok(status) = d.get_str("_id") {
                if status == OrganisationMemberStatus::Active.as_str() {
                    counts.active = counts.active.saturating_add(count);
                } else if status == OrganisationMemberStatus::Invited.as_str() {
                    counts.invited = counts.invited.saturating_add(count);
                } else if status == OrganisationMemberStatus::Suspended.as_str() {
                    counts.suspended = counts.suspended.saturating_add(count);
                }
            }
        }
        Ok(counts)
    }

    async fn find_largest(&self, limit: u64) -> Result<Vec<OrganisationSizeSummary>, AppError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(8);
        let pipeline = vec![
            doc! {
                "$project": {
                    "name": 1,
                    "member_count": { "$size": { "$ifNull": ["$members", []] } },
                    "active_member_count": {
                        "$size": {
                            "$filter": {
                                "input": { "$ifNull": ["$members", []] },
                                "as": "m",
                                "cond": { "$eq": ["$$m.status", OrganisationMemberStatus::Active.as_str()] }
                            }
                        }
                    }
                }
            },
            doc! { "$sort": { "member_count": -1, "name": 1 } },
            doc! { "$limit": limit_i64 },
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
        let mut orgs = Vec::with_capacity(docs.len());
        for d in docs {
            match (d.get_object_id("_id"), d.get_str("name")) {
                (Ok(id), Ok(name)) => {
                    let member_count = d
                        .get_i64("member_count")
                        .ok()
                        .and_then(|v| u64::try_from(v).ok())
                        .or_else(|| {
                            d.get_i32("member_count")
                                .ok()
                                .and_then(|v| u64::try_from(v).ok())
                        })
                        .unwrap_or(0);
                    let active_member_count = d
                        .get_i64("active_member_count")
                        .ok()
                        .and_then(|v| u64::try_from(v).ok())
                        .or_else(|| {
                            d.get_i32("active_member_count")
                                .ok()
                                .and_then(|v| u64::try_from(v).ok())
                        })
                        .unwrap_or(0);
                    orgs.push(OrganisationSizeSummary {
                        id,
                        name: name.to_string(),
                        member_count,
                        active_member_count,
                    });
                }
                _ => {
                    warn!(
                        "Skipping malformed document returned by organisations find_largest aggregation"
                    );
                }
            }
        }
        Ok(orgs)
    }
}
