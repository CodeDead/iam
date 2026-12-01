# Docker Swarm & Portainer Deployment

This directory contains production deployment templates for running **CodeDead IAM** on **Docker Swarm** via **Portainer** backed by **MongoDB Atlas** (Free M0 or higher).

## Files

- [`swarm-stack.yml`](swarm-stack.yml) — Docker Swarm stack using pre-built GHCR images (both backend and unprivileged frontend running with explicit non-root `user` UIDs `10001`/`101`, `read_only: true` root filesystems, `cap_drop: [ALL]`, JSON log rotation, and Swarm long-form `tmpfs` volume mounts with explicit byte limits on port `8080`), external Ed25519 Docker Secrets (`/run/secrets/jwt_{private,public}.pem` owned by UID `10001`), optional `_FILE` secret support for `MONGODB_URI_FILE` and `BOOTSTRAP_SUPER_ADMIN_PASSWORD_FILE`, container + Traefik loadbalancer `/health/ready` checks (not exposed publicly), `start-first` zero-downtime rollouts with rollback, hardened production defaults (`TRUST_PROXY_HEADERS=true`, `TRUST_CF_CONNECTING_IP=false`, `ENABLE_SWAGGER_UI=false`, `AUDIT_LOG_RETENTION_DAYS=90`, `REVOKED_TOKEN_RETENTION_SECONDS=3600`, `PERMISSION_CACHE_TTL_SECONDS=30` [max `300`], `ALLOW_BODY_REFRESH_TOKENS=false`, `REJECT_BROWSER_ORIGIN_FOR_BODY_TOKENS=true`, `ARGON2_MAX_CONCURRENCY=4` with a `384M` backend memory cap, `AUTH_MAX_FAILED_LOGIN_ATTEMPTS=5`, `AUTH_ACCOUNT_LOCKOUT_SECONDS=900`, and optional `ALLOWED_BODY_TOKEN_ORIGINS` for WebView/desktop clients), and Traefik same-domain routing (`/api` → backend, `/` → frontend) with independent per-service HSTS middlewares (`codedead-api-hsts` and `codedead-ui-hsts`).
- [`portainer.env.example`](portainer.env.example) — Environment variable template for Portainer's **"Load variables from `.env` file"** option (`BOOTSTRAP_SUPER_ADMIN_PASSWORD` is intentionally left blank so you set a strong password or `_FILE` secret explicitly before first boot).

## Deployment Steps

1. **Publish images**: Push to `main` or tag `v*.*.*` to trigger [`.github/workflows/docker-publish.yml`](../.github/workflows/docker-publish.yml), which verifies backend & frontend lint/tests/`yarn npm audit` before publishing `ghcr.io/<owner>/<repo>-backend` and `ghcr.io/<owner>/<repo>-frontend` (pin production deployments to semver or `sha-*` tags rather than `:latest`; manual dispatches supplying a custom `vite_api_base_url` publish only to isolated `custom-sha-*` tags).
2. **Generate Ed25519 keys & create Swarm secrets**:
   ```bash
   openssl genpkey -algorithm ED25519 -out jwt_private.pem
   openssl pkey -in jwt_private.pem -pubout -out jwt_public.pem
   ```
   In **Portainer → Secrets**, create external secrets named `codedead_jwt_private_pem` and `codedead_jwt_public_pem` (and optionally a secret for `MONGODB_URI_FILE`).
3. **Configure MongoDB Atlas**: Create a database user with `readWrite` on your configured `MONGODB_DATABASE` (defaults to `user_management`), whitelist your Swarm node public IP(s) under **Network Access**, and tune `MONGODB_MAX_POOL_SIZE` / `MONGODB_MIN_POOL_SIZE` if needed for Atlas M0's 500-connection limit.
4. **Deploy stack in Portainer**: Go to **Stacks → Add stack**, paste `swarm-stack.yml`, populate the variables from `portainer.env.example`, and click **Deploy the stack**.
5. **Post-deploy**: Sign in with the bootstrap Super Administrator, rotate the password via **My Profile**, and remove `BOOTSTRAP_SUPER_ADMIN_PASSWORD` from the stack environment variables.

For full production hardening guidance (multi-replica `PERMISSION_CACHE_TTL_SECONDS=0`, TLS/CORS/SameSite rules, and observability), see [`docs/DEPLOYMENT.md`](../docs/DEPLOYMENT.md).
