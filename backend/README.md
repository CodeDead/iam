# CodeDead IAM — Backend API (Rust / Actix Web / MongoDB)

REST API backend for **CodeDead IAM**, targeting **Rust Edition 2024 (`rustc 1.100.0`)**, **Actix Web 4**, and the official **MongoDB Rust Driver 3**.

## Module Architecture (Zero `mod.rs`)

- `src/web/controller/` — Thin HTTP controllers (`audit`, `auth` supporting default `HttpOnly` cookie + session-bound CSRF sessions with `Origin` allowlist checks on cookie `/login`, `/register`, `/refresh`, and `/logout`, single-session access-JWT `jti` revocation retained past JWT leeway on `logout`, global `POST /api/v1/auth/logout-all`, and opt-in `X-Auth-Transport: body` JSON refresh tokens for desktop/CLI/allowlisted WebView clients with browser-origin, duplicate-header, and ambiguity guards, `users`, `roles`, `permissions`, `organisations`, `profile` with password-confirmed email changes and self-service account deletion, `dashboard`, `health` returning `503` when cached DB readiness fails).
- `src/web/dto/` — Validated API request/response DTOs (`#[serde(deny_unknown_fields)]`, trimmed Unicode-length & control-character validation, bounded ID arrays, and field-granular `Option<Option<String>>` partial profile patches).
- `src/services/` — Business rules, privilege-escalation protection (blocking non-SuperAdmins from managing accounts with permissions they do not hold, changing/verifying their own email via `/users/{id}`, editing protected `is_system` roles, creating lookalike system role names, renaming custom permission `resource.action`, or deleting roles whose `User` fallback grants higher permissions), per-account temporary brute-force lockout (anti-enumeration `401 INVALID_CREDENTIALS`, atomic single-pipeline counter reset after expiry, `auth.account_locked` audit), atomic `login`/`change_password`/`delete_if_active` updates, strict transport-bound & `token_version`-bound refresh token families (`cookie` vs `body`) with session-bound `csrf_token_hash`, rotated-token replay detection on both `/refresh` and `/logout`, and `auth.refresh_token_transport_mismatch` auditing, multi-organisation membership management (capped at 500 members) with optimistic concurrency (`version`) on updates and deletes (`delete_if_version`), delegated admin `initial_owner_email` / `initial_member_ids` creation, idempotent delete auditing, strict tenant isolation & user-data minimization (active-account signup-email invitations with a dedicated rate limiter, capped at 100 pending per org, consent enforcement, non-active owner-promotion lock, name redaction while `invited`, and full PII redaction for `organisations.read`-only callers), structured + persisted audit logging, user-to-organisation membership lookup (`GET /api/v1/users/{id}/organisations`), parallelized permission-filtered dashboard analytics (`tokio::try_join!`), cache invalidation, and session revocation / refresh-token cleanup.
- `src/repository/` — Domain-grouped repositories (`*_repository.rs`) and BSON DAOs (`dao/*.rs`) for `user`, `role`, `permission`, `organisation`, `auth` (including TTL-indexed `revoked_access_tokens` JTI denylist), and `audit` (with batched `$in` lookups, 10s `max_time` query limits on paginated `find_all` queries, and replica-set `WriteConflict` rotation handling).
- `src/middleware/` — JWT authentication (checking `tv` and `jti` revocation before `AccountStatus`), `require_permission` RBAC guards with bounded generation-tracked `PermissionCache`, double-submit CSRF validation (rejecting duplicate `X-CSRF-Token` headers), independent 16-shard cross-worker bounded-memory rate-limit stores (covering `/api/v1`, `/api/v1/auth`, sensitive `/api/v1/profile` mutations, and org member invites, with strict right-to-left `X-Forwarded-For` walking, duplicate `X-Real-IP`/`CF-Connecting-IP` rejection, and opt-in `CF-Connecting-IP` parsing when `TRUST_PROXY_HEADERS=true`), and `RequestIdAndSecurityHeaders` + `RequestIdRootSpanBuilder` (`client_request_id` span correlation).
- `src/security/` — Argon2id password hashing (moving owned semaphore permits into `spawn_blocking` so cancelled requests do not overshoot `ARGON2_MAX_CONCURRENCY`, `zeroize` secret wiping, and timing/overload-equalized dummy verification), EdDSA (Ed25519) JWT signing/verification, key loading with `Zeroizing` PEM buffers and startup sign+verify self-check, and opaque token / SHA-256 helpers.
- `src/database/` — MongoDB connection (with `ping_cached()` serialized under an async mutex and URI zeroization on connect outcome), index initialization (case-insensitive collation on `organisations.name`, compound `users`/`audit_logs` indexes, `refresh_tokens` `expires_at` / `revoked_at` TTL retention and `audit_logs` TTL retention with 32-bit bounds validation and automatic drop when set to `0`), replica-set transaction detection, and idempotent multi-replica `$addToSet` system RBAC seeding with bootstrap email validation.
- `src/openapi.rs` & `src/routes.rs` — Route wiring and vendored OpenAPI 3.1 / Swagger UI documentation (disabled by default in production via `ENABLE_SWAGGER_UI`).

## Quick Start

```bash
cp .env.example .env
# Optionally customize MONGODB_URI and MONGODB_DATABASE (defaults to user_management) in .env
cargo run
```

- API base URL: `http://127.0.0.1:8080/api/v1`
- Swagger UI: `http://127.0.0.1:8080/swagger-ui/`
- Health probes: `GET /health`, `GET /health/ready`

## Commands

```bash
# Formatting & strict Clippy (unsafe_code forbid, unwrap/expect/panic denied)
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings

# Run unit & Actix integration tests (no MongoDB required)
cargo test --locked

# Run live MongoDB repository, index, and seeding test
MONGODB_TEST_URI=mongodb://localhost:27017 cargo test --locked --test mongodb_integration_tests -- --nocapture

# Build optimized release binary (fat LTO, codegen-units=1, stripped, panic=abort)
cargo build --release --locked
```

See [migrations/README.md](migrations/README.md) for MongoDB collections, indexes, and replica-set transaction details, [../docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md) for production Ed25519 key/Swarm secret setup, and the root [README.md](../README.md) for the full API reference.
