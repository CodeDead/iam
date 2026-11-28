use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::common::errors::AppError;

/// Default bound on concurrent Argon2id (~19 MiB each) operations to prevent OOM DoS under auth bursts.
pub const DEFAULT_ARGON2_CONCURRENCY_LIMIT: usize = 8;
const ARGON2_PERMIT_TIMEOUT: Duration = Duration::from_secs(5);

static DUMMY_PASSWORD_HASH: OnceLock<String> = OnceLock::new();
static ARGON2_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn argon2_semaphore() -> &'static Arc<Semaphore> {
    ARGON2_SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(DEFAULT_ARGON2_CONCURRENCY_LIMIT)))
}

/// Configures the maximum concurrent Argon2id operations before first use at startup.
pub fn init_argon2_concurrency(max_concurrency: usize) {
    let bounded = max_concurrency.clamp(1, 64);
    let _ = ARGON2_SEMAPHORE.set(Arc::new(Semaphore::new(bounded)));
}

fn build_argon2() -> Result<Argon2<'static>, AppError> {
    // OWASP-aligned Argon2id parameters: 19 MiB memory, 2 iterations, 1 lane.
    let params = Params::new(19_456, 2, 1, None)
        .map_err(|e| AppError::internal(format!("Failed to construct Argon2id params: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn dummy_password_hash() -> Result<&'static str, AppError> {
    if let Some(existing) = DUMMY_PASSWORD_HASH.get() {
        return Ok(existing.as_str());
    }
    let generated = hash_password_sync("dummy-timing-equalization-secret-01!")?;
    let _ = DUMMY_PASSWORD_HASH.set(generated);
    DUMMY_PASSWORD_HASH
        .get()
        .map(String::as_str)
        .ok_or_else(|| AppError::internal("Failed to initialize dummy password hash"))
}

/// Pre-initializes the dummy Argon2id hash at startup so the first unknown-email login
/// does not pay double latency.
pub fn prewarm_dummy_password_hash() {
    let _ = dummy_password_hash();
}

async fn acquire_argon2_permit() -> Result<OwnedSemaphorePermit, AppError> {
    tokio::time::timeout(
        ARGON2_PERMIT_TIMEOUT,
        Arc::clone(argon2_semaphore()).acquire_owned(),
    )
    .await
    .map_err(|_| {
        AppError::service_unavailable(
            "AUTH_OVERLOADED",
            "Authentication service is temporarily busy; please retry shortly",
        )
    })?
    .map_err(|e| AppError::internal(format!("Argon2 semaphore closed: {e}")))
}

pub fn hash_password_sync(password: &str) -> Result<String, AppError> {
    let argon2 = build_argon2()?;
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|e| AppError::internal(format!("Password hashing failed: {e}")))?;
    Ok(hash.to_string())
}

pub fn verify_password_sync(password: &str, password_hash: &str) -> Result<bool, AppError> {
    let parsed_hash = PasswordHash::new(password_hash)
        .map_err(|e| AppError::internal(format!("Invalid stored password hash format: {e}")))?;
    let argon2 = build_argon2()?;
    Ok(argon2
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok())
}

pub async fn hash_password(password: String) -> Result<String, AppError> {
    let password = Zeroizing::new(password);
    let permit = acquire_argon2_permit().await?;
    tokio::task::spawn_blocking(move || {
        // Hold the owned permit inside the blocking task so client disconnect / future cancellation
        // cannot release concurrency slots while Argon2id is still executing.
        let _permit = permit;
        hash_password_sync(&password)
    })
    .await
    .map_err(|e| AppError::internal(format!("Password hashing task failed: {e}")))?
}

pub async fn verify_password(password: String, password_hash: String) -> Result<bool, AppError> {
    let password = Zeroizing::new(password);
    let permit = acquire_argon2_permit().await?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password_sync(&password, &password_hash)
    })
    .await
    .map_err(|e| AppError::internal(format!("Password verification task failed: {e}")))?
}

/// Performs an Argon2id verification against a dummy hash so unknown-account logins
/// consume the same CPU/memory time and overload status (`503 AUTH_OVERLOADED`) as
/// known-account password mismatches.
pub async fn verify_dummy_password(password: String) -> Result<(), AppError> {
    let password = Zeroizing::new(password);
    let permit = acquire_argon2_permit().await?;
    let _ = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if let Ok(dummy) = dummy_password_hash() {
            let _ = verify_password_sync(&password, dummy);
        }
    })
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_verifies_password_with_argon2id() -> Result<(), AppError> {
        let hash = hash_password_sync("Sup3rS3cret!Pass")?;
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password_sync("Sup3rS3cret!Pass", &hash)?);
        assert!(!verify_password_sync("WrongPassword!1", &hash)?);
        Ok(())
    }

    #[test]
    fn generates_unique_salts_per_hash() -> Result<(), AppError> {
        let h1 = hash_password_sync("SamePass123!")?;
        let h2 = hash_password_sync("SamePass123!")?;
        assert_ne!(h1, h2);
        Ok(())
    }
}
