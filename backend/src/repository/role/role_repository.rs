use std::time::Duration;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use mongodb::{
    Collection, Database,
    bson::{DateTime as BsonDateTime, Document, doc, oid::ObjectId},
    options::{CountOptions, FindOneAndUpdateOptions, FindOptions, ReturnDocument},
};

use crate::{
    common::{errors::AppError, pagination::SortOrder},
    database::mongodb::case_insensitive_collation,
    repository::{permission::permission_repository::regex_escape, role::dao::role::Role},
};

pub const ROLES_COLLECTION: &str = "roles";

#[derive(Debug, Clone, Default)]
pub struct RoleFilter {
    pub search: Option<String>,
    pub skip: u64,
    pub limit: u64,
    pub sort_by: String,
    pub sort_order: Option<SortOrder>,
}

#[async_trait]
pub trait RoleRepository: Send + Sync {
    async fn create(&self, role: &Role) -> Result<Role, AppError>;
    async fn find_by_id(&self, id: ObjectId) -> Result<Option<Role>, AppError>;
    async fn find_by_ids(&self, ids: &[ObjectId]) -> Result<Vec<Role>, AppError>;
    async fn find_by_name(&self, name: &str) -> Result<Option<Role>, AppError>;
    async fn find_by_permission_id(&self, permission_id: ObjectId) -> Result<Vec<Role>, AppError>;
    async fn find_all_by_permission_id(
        &self,
        permission_id: ObjectId,
    ) -> Result<Vec<Role>, AppError>;
    async fn find_all(&self, filter: &RoleFilter) -> Result<(Vec<Role>, u64), AppError>;
    async fn update_metadata(
        &self,
        id: ObjectId,
        expected_version: u64,
        name: Option<String>,
        description: Option<String>,
        now: BsonDateTime,
    ) -> Result<Option<Role>, AppError>;
    async fn update_permissions(
        &self,
        id: ObjectId,
        expected_version: u64,
        permissions: &[ObjectId],
        now: BsonDateTime,
    ) -> Result<Option<Role>, AppError>;
    async fn add_permissions(
        &self,
        id: ObjectId,
        permissions: &[ObjectId],
        now: BsonDateTime,
    ) -> Result<bool, AppError>;
    async fn delete(&self, id: ObjectId, expected_version: u64) -> Result<bool, AppError>;
    async fn remove_permission_from_all_roles(
        &self,
        permission_id: ObjectId,
    ) -> Result<(), AppError>;
    async fn count_all(&self) -> Result<u64, AppError>;
    async fn count_by_system(&self, is_system: bool) -> Result<u64, AppError>;
}

pub struct MongoRoleRepository {
    collection: Collection<Role>,
}

impl MongoRoleRepository {
    pub fn new(db: &Database) -> Self {
        Self {
            collection: db.collection(ROLES_COLLECTION),
        }
    }
}

#[async_trait]
impl RoleRepository for MongoRoleRepository {
    async fn create(&self, role: &Role) -> Result<Role, AppError> {
        self.collection.insert_one(role).await?;
        Ok(role.clone())
    }

    async fn find_by_id(&self, id: ObjectId) -> Result<Option<Role>, AppError> {
        Ok(self.collection.find_one(doc! { "_id": id }).await?)
    }

    async fn find_by_ids(&self, ids: &[ObjectId]) -> Result<Vec<Role>, AppError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let cursor = self.collection.find(doc! { "_id": { "$in": ids } }).await?;
        let roles: Vec<Role> = cursor.try_collect().await?;
        Ok(roles)
    }

    async fn find_by_name(&self, name: &str) -> Result<Option<Role>, AppError> {
        Ok(self
            .collection
            .find_one(doc! { "name": name.trim() })
            .collation(case_insensitive_collation())
            .await?)
    }

    async fn find_by_permission_id(&self, permission_id: ObjectId) -> Result<Vec<Role>, AppError> {
        let options = FindOptions::builder()
            .sort(doc! { "name": 1 })
            .limit(500)
            .max_time(Duration::from_secs(10))
            .build();
        let cursor = self
            .collection
            .find(doc! { "permissions": permission_id })
            .with_options(options)
            .await?;
        let roles: Vec<Role> = cursor.try_collect().await?;
        Ok(roles)
    }

    async fn find_all_by_permission_id(
        &self,
        permission_id: ObjectId,
    ) -> Result<Vec<Role>, AppError> {
        let options = FindOptions::builder()
            .max_time(Duration::from_secs(10))
            .build();
        let cursor = self
            .collection
            .find(doc! { "permissions": permission_id })
            .with_options(options)
            .await?;
        let roles: Vec<Role> = cursor.try_collect().await?;
        Ok(roles)
    }

    async fn find_all(&self, filter: &RoleFilter) -> Result<(Vec<Role>, u64), AppError> {
        let mut query = Document::new();
        if let Some(ref search) = filter.search {
            let trimmed = search.trim();
            if !trimmed.is_empty() {
                let escaped = regex_escape(trimmed);
                query.insert(
                    "$or",
                    vec![
                        doc! { "name": { "$regex": &escaped, "$options": "i" } },
                        doc! { "description": { "$regex": &escaped, "$options": "i" } },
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
            "name" | "created_at" | "updated_at" | "is_system" => filter.sort_by.as_str(),
            _ => "name",
        };
        let sort_dir = filter.sort_order.unwrap_or(SortOrder::Asc).as_mongo_dir();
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
        let items: Vec<Role> = cursor.try_collect().await?;
        Ok((items, total))
    }

    async fn update_metadata(
        &self,
        id: ObjectId,
        expected_version: u64,
        name: Option<String>,
        description: Option<String>,
        now: BsonDateTime,
    ) -> Result<Option<Role>, AppError> {
        let mut set_doc = doc! { "updated_at": now };
        if let Some(name) = name {
            set_doc.insert("name", name);
        }
        if let Some(description) = description {
            set_doc.insert("description", description);
        }
        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let updated = self
            .collection
            .find_one_and_update(
                versioned_id_filter(id, expected_version, None),
                doc! {
                    "$set": set_doc,
                    "$inc": { "version": 1_i64 },
                },
            )
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn update_permissions(
        &self,
        id: ObjectId,
        expected_version: u64,
        permissions: &[ObjectId],
        now: BsonDateTime,
    ) -> Result<Option<Role>, AppError> {
        let options = FindOneAndUpdateOptions::builder()
            .return_document(ReturnDocument::After)
            .build();
        let updated = self
            .collection
            .find_one_and_update(
                versioned_id_filter(id, expected_version, None),
                doc! {
                    "$set": {
                        "permissions": permissions,
                        "updated_at": now,
                    },
                    "$inc": { "version": 1_i64 },
                },
            )
            .with_options(options)
            .await?;
        Ok(updated)
    }

    async fn add_permissions(
        &self,
        id: ObjectId,
        permissions: &[ObjectId],
        now: BsonDateTime,
    ) -> Result<bool, AppError> {
        if permissions.is_empty() {
            return Ok(false);
        }
        let res = self
            .collection
            .update_one(
                doc! { "_id": id },
                doc! {
                    "$addToSet": { "permissions": { "$each": permissions } },
                    "$set": { "updated_at": now },
                    "$inc": { "version": 1_i64 },
                },
            )
            .await?;
        Ok(res.matched_count > 0)
    }

    async fn delete(&self, id: ObjectId, expected_version: u64) -> Result<bool, AppError> {
        let res = self
            .collection
            .delete_one(versioned_id_filter(id, expected_version, Some(false)))
            .await?;
        Ok(res.deleted_count > 0)
    }

    async fn remove_permission_from_all_roles(
        &self,
        permission_id: ObjectId,
    ) -> Result<(), AppError> {
        self.collection
            .update_many(
                doc! { "permissions": permission_id },
                doc! {
                    "$pull": { "permissions": permission_id },
                    "$set": { "updated_at": BsonDateTime::now() },
                    "$inc": { "version": 1_i64 },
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
}

pub(crate) fn versioned_id_filter(
    id: ObjectId,
    expected_version: u64,
    is_system: Option<bool>,
) -> Document {
    let expected_i64 = i64::try_from(expected_version).unwrap_or(i64::MAX);
    let mut filter = if expected_version == 0 {
        doc! {
            "_id": id,
            "$or": [
                { "version": expected_i64 },
                { "version": { "$exists": false } },
            ],
        }
    } else {
        doc! {
            "_id": id,
            "version": expected_i64,
        }
    };
    if let Some(flag) = is_system {
        filter.insert("is_system", flag);
    }
    filter
}
