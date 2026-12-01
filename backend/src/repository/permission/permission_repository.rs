use std::time::Duration;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use mongodb::{
    Collection, Database,
    bson::{DateTime as BsonDateTime, Document, doc, oid::ObjectId},
    options::{
        AggregateOptions, CountOptions, FindOneAndUpdateOptions, FindOptions, ReturnDocument,
    },
};

use crate::{
    common::{errors::AppError, pagination::SortOrder},
    repository::{
        permission::dao::permission::Permission, role::role_repository::versioned_id_filter,
    },
};

pub const PERMISSIONS_COLLECTION: &str = "permissions";

#[derive(Debug, Clone, Default)]
pub struct PermissionFilter {
    pub search: Option<String>,
    pub resource: Option<String>,
    pub skip: u64,
    pub limit: u64,
    pub sort_by: String,
    pub sort_order: Option<SortOrder>,
}

#[async_trait]
pub trait PermissionRepository: Send + Sync {
    async fn create(&self, permission: &Permission) -> Result<Permission, AppError>;
    async fn find_by_id(&self, id: ObjectId) -> Result<Option<Permission>, AppError>;
    async fn find_by_ids(&self, ids: &[ObjectId]) -> Result<Vec<Permission>, AppError>;
    async fn find_by_name(&self, name: &str) -> Result<Option<Permission>, AppError>;
    async fn find_all(&self, filter: &PermissionFilter)
    -> Result<(Vec<Permission>, u64), AppError>;
    #[allow(clippy::too_many_arguments)]
    async fn update_fields(
        &self,
        id: ObjectId,
        expected_version: u64,
        name: &str,
        resource: &str,
        action: &str,
        description: &str,
        now: BsonDateTime,
    ) -> Result<Option<Permission>, AppError>;
    async fn delete(&self, id: ObjectId, expected_version: u64) -> Result<bool, AppError>;
    async fn count_all(&self) -> Result<u64, AppError>;
    async fn count_by_system(&self, is_system: bool) -> Result<u64, AppError>;
    async fn count_by_resource(&self) -> Result<Vec<(String, u64)>, AppError>;
}

pub struct MongoPermissionRepository {
    collection: Collection<Permission>,
}

impl MongoPermissionRepository {
    pub fn new(db: &Database) -> Self {
        Self {
            collection: db.collection(PERMISSIONS_COLLECTION),
        }
    }
}

#[async_trait]
impl PermissionRepository for MongoPermissionRepository {
    async fn create(&self, permission: &Permission) -> Result<Permission, AppError> {
        self.collection.insert_one(permission).await?;
        Ok(permission.clone())
    }

    async fn find_by_id(&self, id: ObjectId) -> Result<Option<Permission>, AppError> {
        let result = self.collection.find_one(doc! { "_id": id }).await?;
        Ok(result)
    }

    async fn find_by_ids(&self, ids: &[ObjectId]) -> Result<Vec<Permission>, AppError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let cursor = self.collection.find(doc! { "_id": { "$in": ids } }).await?;
        let items: Vec<Permission> = cursor.try_collect().await?;
        Ok(items)
    }

    async fn find_by_name(&self, name: &str) -> Result<Option<Permission>, AppError> {
        let result = self.collection.find_one(doc! { "name": name }).await?;
        Ok(result)
    }

    async fn find_all(
        &self,
        filter: &PermissionFilter,
    ) -> Result<(Vec<Permission>, u64), AppError> {
        let mut query = Document::new();
        if let Some(ref resource) = filter.resource {
            let trimmed = resource.trim();
            if !trimmed.is_empty() {
                query.insert("resource", trimmed);
            }
        }
        if let Some(ref search) = filter.search {
            let trimmed = search.trim();
            if !trimmed.is_empty() {
                let escaped = regex_escape(trimmed);
                query.insert(
                    "$or",
                    vec![
                        doc! { "name": { "$regex": &escaped, "$options": "i" } },
                        doc! { "description": { "$regex": &escaped, "$options": "i" } },
                        doc! { "resource": { "$regex": &escaped, "$options": "i" } },
                    ],
                );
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
            "name" | "resource" | "action" | "created_at" | "updated_at" => filter.sort_by.as_str(),
            _ => "name",
        };
        let sort_dir = filter.sort_order.unwrap_or(SortOrder::Asc).as_mongo_dir();

        let limit = i64::try_from(filter.limit).unwrap_or(100);
        let options = FindOptions::builder()
            .skip(filter.skip)
            .limit(limit)
            .sort(doc! { sort_field: sort_dir })
            .max_time(query_timeout)
            .build();

        let cursor = self.collection.find(query).with_options(options).await?;
        let items: Vec<Permission> = cursor.try_collect().await?;
        Ok((items, total))
    }

    async fn update_fields(
        &self,
        id: ObjectId,
        expected_version: u64,
        name: &str,
        resource: &str,
        action: &str,
        description: &str,
        now: BsonDateTime,
    ) -> Result<Option<Permission>, AppError> {
        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let updated = self
            .collection
            .find_one_and_update(
                versioned_id_filter(id, expected_version, Some(false)),
                doc! {
                    "$set": {
                        "name": name,
                        "resource": resource,
                        "action": action,
                        "description": description,
                        "updated_at": now,
                    },
                    "$inc": { "version": 1_i64 },
                },
            )
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn delete(&self, id: ObjectId, expected_version: u64) -> Result<bool, AppError> {
        let res = self
            .collection
            .delete_one(versioned_id_filter(id, expected_version, Some(false)))
            .await?;
        Ok(res.deleted_count > 0)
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

    async fn count_by_system(&self, is_system: bool) -> Result<u64, AppError> {
        let opts = CountOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        Ok(self
            .collection
            .count_documents(doc! { "is_system": is_system })
            .with_options(opts)
            .await?)
    }

    async fn count_by_resource(&self) -> Result<Vec<(String, u64)>, AppError> {
        let pipeline = vec![
            doc! { "$group": { "_id": "$resource", "count": { "$sum": 1 } } },
            doc! { "$sort": { "count": -1, "_id": 1 } },
            doc! { "$limit": 25 },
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
        let mut results = Vec::with_capacity(docs.len());
        for d in docs {
            if let Ok(resource) = d.get_str("_id") {
                let count = d
                    .get_i64("count")
                    .ok()
                    .and_then(|v| u64::try_from(v).ok())
                    .or_else(|| d.get_i32("count").ok().and_then(|v| u64::try_from(v).ok()))
                    .unwrap_or(0);
                results.push((resource.to_string(), count));
            }
        }
        Ok(results)
    }
}

const MAX_SEARCH_CHARS: usize = 200;

pub fn regex_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_SEARCH_CHARS) + 8);
    for ch in input.chars().filter(|&c| c != '\0').take(MAX_SEARCH_CHARS) {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}
