# CodeDead IAM — Backend API (Rust / Actix Web / MongoDB)

REST API backend for **CodeDead IAM**, targeting **Rust Edition 2024 (`rustc 1.100.0`)**, **Actix Web 4**, and the official **MongoDB Rust Driver 3**.

## Module Architecture (Zero `mod.rs`)

- `src/web/controller/` — Thin HTTP controllers (`audit`, `auth` supporting default `HttpOnly` cookie + session-bound CSRF sessions, single-session access-JWT `jti` revocation on `logout`, global `POST /api/v1/auth/logout-all`, and opt-in `X-Auth-Transport: body` JSON refresh tokens for desktop/CLI/allowlisted WebView clients with browser-origin, duplicate-header, and ambiguity guards, `users`, `roles`, `permissions`, `organisations`, `profile` with password-confirmed email changes and self-service account deletion, `dashboard`, `health` returning `503` when DB readiness fails).
- `src/web/dto/` — Validated API request/response DTOs (`#[serde(deny_unknown_fields)]`, trimmed Unicode-length & control-character validation, bounded ID arrays).
- `src/services/` — Business rules, privilege-escalation protection (blocking non-SuperAdmins from managing accounts with permissions they do not hold or self-verifying emails), per-account temporary brute-force lockout (`auth.account_locked`), atomic `login`/`change_password` updates, strict transport-bound refresh token families (`cookie` vs `body`) with session-bound `csrf_token_hash` and `auth.refresh_token_transport_mismatch` auditing, multi-organisation membership management (capped at 500 members) with optimistic concurrency (`version`) on both updates and deletes (`delete_if_version`), delegated admin `initial_owner_email` / `initial_member_ids` creation, idempotent delete auditing, strict tenant isolation & user-data minimization (active-account signup-email invitations rate-limited via `auth_limiter`, capped at 100 pending per org, consent enforcement, non-active owner-promotion lock, name redaction while `invited`, and full PII redaction for `organisations.read` callers lacking `users.read`), structured + persisted audit logging, user-to-organisation membership lookup (`GET /api/v1/users/{id}/organisations`), parallelized permission-filtered dashboard analytics (`tokio::try_join!`), cache invalidation, and session revocation / refresh-token cleanup.
- `src/repository/` — Domain-grouped repositories (`*_repository.rs`) and BSON DAOs (`dao/*.rs`) for `user`, `role`, `permission`, `organisation`, `auth` (including TTL-indexed `revoked_access_tokens` JTI denylist), and `audit` (with batched `$in` lookups and replica-set `WriteConflict` rotation handling).
- `src/middleware/` — JWT authentication (with `tv` and `jti` revocation checks), `require_permission` RBAC guards with bounded generation-tracked `PermissionCache`, double-submit CSRF validation, 16-shard cross-worker bounded-memory rate limiting (covering `/api/v1`, `/api/v1/auth`, password-verifying `/api/v1/profile` mutations, and org member invites, with safe right-to-left `X-Forwarded-For` / opt-in `CF-Connecting-IP` parsing when `TRUST_PROXY_HEADERS=true`), and request ID / security headers.
- `src/security/` — Argon2id password hashing (with configurable concurrency cap, `zeroize` secret wiping, and timing/overload-equalized dummy verification), EdDSA (Ed25519) JWT signing/verification, key loading with `Zeroizing` PEM buffers and startup sign+verify self-check, and opaque token / SHA-256 helpers.
- `src/database/` — MongoDB connection, index initialization (case-insensitive collation on `organisations.name`, `refresh_tokens` `expires_at` / `revoked_at` TTL retention and `audit_logs` TTL retention with automatic drop when set to `0`), replica-set transaction detection, and idempotent multi-replica system RBAC seeding.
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
