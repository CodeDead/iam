use std::{
    collections::{HashMap, HashSet},
    future::{Future, Ready, ready},
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use actix_web::{
    Error, HttpMessage,
    body::EitherBody,
    dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready},
};
use mongodb::{
    Collection, Database,
    bson::{Document, doc, oid::ObjectId},
    options::{FindOneAndUpdateOptions, FindOneOptions, ReturnDocument},
};
use tokio::sync::RwLock;
use tracing::warn;

use crate::{
    common::errors::AppError,
    database::{mongodb::SYSTEM_METADATA_COLLECTION, seed::ROLE_SUPER_ADMIN},
    middleware::authentication::AuthenticatedUser,
    repository::{
        permission::permission_repository::PermissionRepository,
        role::role_repository::RoleRepository,
    },
};

#[derive(Debug, Clone)]
pub struct ResolvedAccess {
    pub role_names: HashSet<String>,
    pub permissions: HashSet<String>,
    pub is_super_admin: bool,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    role_ids: Vec<ObjectId>,
    access: ResolvedAccess,
    expires_at: Instant,
}

fn sorted_role_ids(role_ids: &[ObjectId]) -> Vec<ObjectId> {
    let mut ids = role_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    ids
}

const MAX_PERMISSION_CACHE_ENTRIES: usize = 10_000;
const RBAC_VERSION_DOC_ID: &str = "rbac_version";
const RBAC_VERSION_POLL_INTERVAL_MS: u64 = 1_000;
const RBAC_VERSION_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct RemoteVersionTracker {
    epoch: Instant,
    last_checked_ms: AtomicU64,
    known_version: AtomicI64,
}

impl RemoteVersionTracker {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last_checked_ms: AtomicU64::new(0),
            known_version: AtomicI64::new(0),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    fn try_claim_poll_window(&self) -> bool {
        let now_ms = self.elapsed_ms();
        loop {
            let prev = self.last_checked_ms.load(Ordering::Acquire);
            if prev != 0 && now_ms.saturating_sub(prev) < RBAC_VERSION_POLL_INTERVAL_MS {
                return false;
            }
            if self
                .last_checked_ms
                .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    fn advance_known_version(&self, candidate: i64) -> bool {
        let prev = self.known_version.fetch_max(candidate, Ordering::AcqRel);
        candidate > prev
    }
}

#[derive(Clone)]
pub struct PermissionCache {
    ttl: Duration,
    entries: Arc<RwLock<HashMap<ObjectId, CacheEntry>>>,
    generation: Arc<AtomicU64>,
    remote_meta: Option<Collection<Document>>,
    remote_tracker: Arc<RemoteVersionTracker>,
}

impl PermissionCache {
    pub fn new(ttl_seconds: u64) -> Self {
        Self {
            ttl: Duration::from_secs(ttl_seconds),
            entries: Arc::new(RwLock::new(HashMap::new())),
            generation: Arc::new(AtomicU64::new(0)),
            remote_meta: None,
            remote_tracker: Arc::new(RemoteVersionTracker::new()),
        }
    }

    pub fn with_mongodb(ttl_seconds: u64, db: &Database) -> Self {
        Self {
            ttl: Duration::from_secs(ttl_seconds),
            entries: Arc::new(RwLock::new(HashMap::new())),
            generation: Arc::new(AtomicU64::new(0)),
            remote_meta: Some(db.collection(SYSTEM_METADATA_COLLECTION)),
            remote_tracker: Arc::new(RemoteVersionTracker::new()),
        }
    }

    async fn clear_local_entries(&self) {
        let mut guard = self.entries.write().await;
        guard.clear();
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    async fn sync_remote_rbac_version(&self) {
        let Some(ref coll) = self.remote_meta else {
            return;
        };
        if self.ttl.is_zero() || !self.remote_tracker.try_claim_poll_window() {
            return;
        }
        // Only the single winner of the 1s poll window queries MongoDB, with a short timeout
        // and no mutex held across network I/O so other workers never block during DB latency.
        let options = FindOneOptions::builder()
            .max_time(RBAC_VERSION_QUERY_TIMEOUT)
            .build();
        match coll
            .find_one(doc! { "_id": RBAC_VERSION_DOC_ID })
            .with_options(options)
            .await
        {
            Ok(Some(doc)) => {
                let remote_ver = doc
                    .get_i64("version")
                    .ok()
                    .or_else(|| doc.get_i32("version").ok().map(i64::from))
                    .unwrap_or(0);
                if self.remote_tracker.advance_known_version(remote_ver) {
                    self.clear_local_entries().await;
                }
            }
            Ok(None) => {}
            Err(err) => {
                warn!(
                    error = %err,
                    "Failed to poll shared RBAC version from MongoDB; clearing local permission cache defensively"
                );
                self.clear_local_entries().await;
            }
        }
    }

    pub async fn resolve_user_access_uncached(
        &self,
        role_ids: &[ObjectId],
        role_repo: &Arc<dyn RoleRepository>,
        permission_repo: &Arc<dyn PermissionRepository>,
    ) -> Result<ResolvedAccess, AppError> {
        let roles = role_repo.find_by_ids(role_ids).await?;
        let mut role_names = HashSet::with_capacity(roles.len());
        let mut perm_ids: HashSet<ObjectId> = HashSet::new();
        let mut is_super_admin = false;

        for role in roles {
            if role.name == ROLE_SUPER_ADMIN {
                is_super_admin = true;
            }
            role_names.insert(role.name);
            for pid in role.permissions {
                perm_ids.insert(pid);
            }
        }

        let perm_id_vec: Vec<ObjectId> = perm_ids.into_iter().collect();
        let perms = permission_repo.find_by_ids(&perm_id_vec).await?;
        let permissions: HashSet<String> = perms.into_iter().map(|p| p.name).collect();

        Ok(ResolvedAccess {
            role_names,
            permissions,
            is_super_admin,
        })
    }

    pub async fn resolve_user_access(
        &self,
        user_id: ObjectId,
        role_ids: &[ObjectId],
        role_repo: &Arc<dyn RoleRepository>,
        permission_repo: &Arc<dyn PermissionRepository>,
    ) -> Result<ResolvedAccess, AppError> {
        self.sync_remote_rbac_version().await;
        let normalized_roles = sorted_role_ids(role_ids);
        let start_generation = self.generation.load(Ordering::Acquire);
        if !self.ttl.is_zero() {
            let guard = self.entries.read().await;
            if let Some(entry) = guard.get(&user_id)
                && entry.expires_at > Instant::now()
                && entry.role_ids == normalized_roles
            {
                return Ok(entry.access.clone());
            }
        }

        let access = self
            .resolve_user_access_uncached(&normalized_roles, role_repo, permission_repo)
            .await?;

        // Only cache if no invalidation occurred while resolving from DB.
        if !self.ttl.is_zero() && self.generation.load(Ordering::Acquire) == start_generation {
            let now = Instant::now();
            let mut guard = self.entries.write().await;
            if self.generation.load(Ordering::Acquire) == start_generation {
                if guard.len() >= MAX_PERMISSION_CACHE_ENTRIES {
                    guard.retain(|_, entry| entry.expires_at > now);
                    if guard.len() >= MAX_PERMISSION_CACHE_ENTRIES
                        && let Some(oldest_key) = guard
                            .iter()
                            .min_by_key(|(_, entry)| entry.expires_at)
                            .map(|(k, _)| *k)
                    {
                        guard.remove(&oldest_key);
                    }
                }
                guard.insert(
                    user_id,
                    CacheEntry {
                        role_ids: normalized_roles,
                        access: access.clone(),
                        expires_at: now + self.ttl,
                    },
                );
            }
        }

        Ok(access)
    }

    pub async fn invalidate_user(&self, user_id: ObjectId) {
        let mut guard = self.entries.write().await;
        guard.remove(&user_id);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub async fn invalidate_all(&self) {
        self.clear_local_entries().await;
        if let Some(ref coll) = self.remote_meta {
            let options = FindOneAndUpdateOptions::builder()
                .upsert(true)
                .return_document(ReturnDocument::After)
                .max_time(RBAC_VERSION_QUERY_TIMEOUT)
                .build();
            match coll
                .find_one_and_update(
                    doc! { "_id": RBAC_VERSION_DOC_ID },
                    doc! { "$inc": { "version": 1_i64 } },
                )
                .with_options(options)
                .await
            {
                Ok(Some(doc)) => {
                    let next_ver = doc
                        .get_i64("version")
                        .ok()
                        .or_else(|| doc.get_i32("version").ok().map(i64::from))
                        .unwrap_or(0);
                    // Re-clear local entries after bumping the remote counter so concurrent
                    // cross-replica revocations interleaved during this DB roundtrip are never swallowed.
                    self.clear_local_entries().await;
                    self.remote_tracker.advance_known_version(next_ver);
                    self.remote_tracker
                        .last_checked_ms
                        .store(self.remote_tracker.elapsed_ms(), Ordering::Release);
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        error = %err,
                        "Failed to bump shared RBAC version in MongoDB during cache invalidation"
                    );
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct RequirePermission {
    required: Rc<Vec<&'static str>>,
}

impl RequirePermission {
    pub fn new(permission: &'static str) -> Self {
        Self {
            required: Rc::new(vec![permission]),
        }
    }

    pub fn all(permissions: &[&'static str]) -> Self {
        Self {
            required: Rc::new(permissions.to_vec()),
        }
    }
}

pub fn require_permission(permission: &'static str) -> RequirePermission {
    RequirePermission::new(permission)
}

pub fn require_all_permissions(permissions: &[&'static str]) -> RequirePermission {
    RequirePermission::all(permissions)
}

impl<S, B> Transform<S, ServiceRequest> for RequirePermission
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = RequirePermissionMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RequirePermissionMiddleware {
            service: Rc::new(service),
            required: Rc::clone(&self.required),
        }))
    }
}

pub struct RequirePermissionMiddleware<S> {
    service: Rc<S>,
    required: Rc<Vec<&'static str>>,
}

impl<S, B> Service<ServiceRequest> for RequirePermissionMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = Rc::clone(&self.service);
        let required = Rc::clone(&self.required);

        Box::pin(async move {
            let auth_check = {
                let extensions = req.extensions();
                let user = extensions.get::<AuthenticatedUser>().ok_or_else(|| {
                    AppError::unauthorized(
                        "UNAUTHENTICATED",
                        "Authentication is required to access this resource",
                    )
                });
                match user {
                    Ok(u) => u.require_all_permissions(&required),
                    Err(e) => Err(e),
                }
            };

            match auth_check {
                Ok(()) => {
                    let res = service.call(req).await?;
                    Ok(res.map_into_left_body())
                }
                Err(app_err) => Ok(req.error_response(app_err).map_into_right_body()),
            }
        })
    }
}
