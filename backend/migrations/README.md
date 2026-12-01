# MongoDB Schema, Indexes & Migrations

This application uses MongoDB with automated, idempotent index initialization and concurrency-safe system RBAC seeding at startup ([`src/database/mongodb.rs`](../src/database/mongodb.rs) and [`src/database/seed.rs`](../src/database/seed.rs)) inside the database configured via `MONGODB_DATABASE` (defaults to `user_management`). When new system permissions (such as `organisations.*`, `audit_logs.read`, and `profile.delete`) are introduced on upgrade, startup seeding automatically creates them and backfills them onto existing default system roles without overwriting custom role edits.

BSON Data Access Objects (DAOs) and repository implementations live under [`src/repository/`](../src/repository/):
- `src/repository/user/{user_repository.rs, dao/user.rs}`
- `src/repository/role/{role_repository.rs, dao/role.rs}`
- `src/repository/permission/{permission_repository.rs, dao/permission.rs}`
- `src/repository/organisation/{organisation_repository.rs, dao/organisation.rs}`
- `src/repository/auth/{refresh_token_repository.rs, dao/refresh_token.rs}`
- `src/repository/audit/{audit_log_repository.rs, dao/audit_log.rs}`

## Collections & Indexes

### 1. `users`
- `email`: **Unique** ascending index (`email_unique`)
- `status`: Ascending index (`status_idx`)
- `roles`: Multikey ascending index (`roles_idx`)
- `roles`, `status`: Compound ascending index (`roles_status_idx`) backing active-role counts (e.g. last active `Super Administrator` protection)
- `created_at`: Descending index (`created_at_desc`)

### 2. `roles`
- `name`: **Case-insensitive unique** ascending index (`role_name_unique`, `{ locale: "en", strength: 2 }` collation); upgrades from earlier non-collated indexes automatically drop and recreate the index on startup (failing with a clear migration error if case-variant duplicate custom roles exist)
- `permissions`: Multikey ascending index (`permissions_idx`)
- `is_system`: Ascending index (`is_system_idx`)
- **Optimistic concurrency (`version`)**: Role metadata, permission updates, and deletions match and increment a `version` counter (`409 CONCURRENT_MODIFICATION` on concurrent mutation races)

### 3. `permissions`
- `name`: **Unique** ascending index (`permission_name_unique`)
- `resource`, `action`: Compound **unique** ascending index (`resource_action_unique`)
- `is_system`: Ascending index (`perm_is_system_idx`)
- **Optimistic concurrency (`version`)**: Custom permission updates and deletions match and increment a `version` counter (`409 CONCURRENT_MODIFICATION` on concurrent mutation races)

### 4. `organisations`
- `name`: **Case-insensitive unique** ascending index (`org_name_unique`, `{ locale: "en", strength: 2 }` collation)
- `members.user_id`: Multikey ascending index (`org_members_user_id_idx`) for fast user membership queries and user-deletion cleanup
- `created_at`: Descending index (`org_created_at_desc`) backing pagination and 7-day dashboard growth metrics
- `updated_at`: Descending index (`org_updated_at_desc`) backing updated-time sorting
- **Optimistic concurrency (`version`)**: Organisation updates match and increment a `version` counter (`409 CONCURRENT_MODIFICATION` on concurrent mutation races), solo-org auto-deletes use `delete_if_version`, and bulk `$pull` membership cleanup on user deletion also increments `version` so concurrent updates cannot re-insert deleted users.

### 5. `refresh_tokens`
- `token_hash`: **Unique** ascending index (`token_hash_unique`)
- `user_id`: Ascending index (`user_id_idx`)
- `family_id`: Ascending index (`family_id_idx`)
- `family_id`, `revoked_at`: Compound index (`family_revoked_at_idx`) used to prune old rotated tokens to at most 5 per session family
- `user_id`, `revoked_at`, `expires_at`: Compound index (`user_active_tokens_idx`) backing per-user active session counts
- `revoked_at`, `expires_at`: Compound index (`active_tokens_idx`) backing dashboard active session counts
- `transport`: Persisted per token (`"cookie"` or `"body"`), strictly binding each token family to its original channel across rotations
- `csrf_token_hash`: SHA-256 hash of the session's CSRF token (for cookie sessions), cryptographically binding double-submit CSRF checks to the active refresh token
- `token_version`: Captures the user's `token_version` at issuance/rotation so concurrent `logout-all`, password changes, or role updates immediately invalidate in-flight refresh tokens (`401 SESSION_REVOKED`)
- `expires_at`: TTL index (`expires_at_ttl`, `expireAfterSeconds: 0`) for automatic MongoDB cleanup of expired tokens
- `revoked_at`: TTL index (`revoked_at_ttl`, controlled by `REVOKED_TOKEN_RETENTION_SECONDS`, default `3600` seconds, max `2147483647`; setting `0` drops/disables the index) for automatic cleanup of revoked tokens (active sessions with `revoked_at: null` are unaffected; logout and account deletion also hard-delete tokens immediately)

### 6. `revoked_access_tokens`
- `jti`: **Unique** ascending index (`jti_unique`) storing revoked access-token JTIs and session-family revocation markers (`sid:<family_id>`) written on single-session `POST /api/v1/auth/logout`
- `expires_at`: TTL index (`revoked_jti_expires_at_ttl`, `expireAfterSeconds: 0`) automatically purging entries after `JWT exp + JWT_LEEWAY_SECONDS + 5s` so logged-out JWTs cannot be accepted during validation leeway

### 7. `audit_logs`
- `created_at`: Descending index (`audit_created_at_desc`) backing 7-day dashboard activity aggregations, plus optional TTL index (`audit_created_at_ttl`, controlled by `AUDIT_LOG_RETENTION_DAYS`, default `90` days, max `24855` days; setting `0` drops/disables the index)
- `created_at`, `_id`: Compound descending index (`audit_created_at_id_desc`) backing deterministic paginated listings
- `actor_email`, `created_at`: Compound index (`audit_actor_email_created_at`) backing actor email filtering
- `action`, `created_at`: Compound index (`audit_action_created_at`) backing action filters and 24h/7d failed-login & token-reuse security alert counts on the dashboard
- `resource_type`, `created_at`: Compound index (`audit_resource_type_created_at`)
- `actor_id`, `created_at`: Compound index (`audit_actor_id_created_at`)

### 8. `system_locks`
- `_id`: Named distributed lease keys (`super_admin_mutation`, `org_owner_account_delete`) using plain `_id` upsert filters with aggregation-pipeline server-time (`$$NOW` / `$dateAdd`) lease acquisition and expiry takeover so replica wall-clock skew cannot break mutual exclusion
- `expires_at`: TTL index (`system_locks_expires_at_ttl`, `expireAfterSeconds: 0`) for automatic cleanup of abandoned leases

### 9. `system_metadata`
- `_id`: Shared coordination metadata documents (e.g., `rbac_version`) incremented on role/permission mutations so multi-replica `PermissionCache` instances detect and invalidate stale entries within 1 second

All paginated `find_all` listing queries, dashboard aggregations, and bounded lookup queries across `users`, `roles`, `permissions`, `organisations`, `refresh_tokens`, and `audit_logs` enforce a 10-second MongoDB `max_time` timeout.

## MongoDB Replica Set Requirement for Transactions

Multi-document ACID transactions in MongoDB require a **Replica Set** (even a single-node replica set in local development, e.g., `rs0`).

- **Transactional operation**: Atomic refresh-token rotation in `src/repository/auth/refresh_token_repository.rs` (revoking the consumed token and inserting its replacement within a single transaction, matching `WriteConflict` code `112` for concurrent rotation detection while guarding against false-positive breach remediation if a transient abort left the token unrevoked), followed by best-effort per-family pruning that retains at most 5 recent revoked tokens per session.
- **Coordinated referential & session operations**: Deleting a custom role or permission cleans up references in `users.roles` / `roles.permissions` and immediately invalidates the in-memory `PermissionCache`; updating user roles or disabling accounts increments `token_version` (invalidating active access JWTs), revokes active refresh tokens, and invalidates cached permissions; logging out hard-deletes the session's token family; and deleting a user or self-deleting an account validates pre-deletion that the user is not the last active owner of any shared organisation (`409 LAST_ORG_OWNER_PROTECTED`), deletes the user, then automatically deletes solo organisations where the deleted user was an active owner with no other active members, pulls them from remaining `organisations.members` arrays (incrementing `version`), and hard-deletes all refresh tokens for that user.

At startup, [`src/database/mongodb.rs`](../src/database/mongodb.rs) detects whether the connected MongoDB deployment is a replica set or sharded cluster. In `docker-compose.yml`, `mongo:9` is pre-configured via `mongo/mongod.dev.conf` as a single-node replica set (`rs0`, bound to `127.0.0.1:27017`) so transactions work out of the box. Against standalone MongoDB instances without a replica set, the backend logs a startup warning and falls back to conditional atomic updates (production deployments MUST run a replica set).
