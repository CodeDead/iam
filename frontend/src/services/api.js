import axios from 'axios';
import { API_BASE_URL, CSRF_COOKIE_NAME, CSRF_HEADER_NAME } from '../config/api';
import { getCookie } from '../utils/cookies';

// Access token and CSRF token are kept strictly in memory (never localStorage).
let accessToken = null;
let csrfTokenMemory = null;
let refreshPromise = null;
let authEpoch = 0;
let sessionIdentityEpoch = 0;
let activeSessionUserId = null;
let isLoggingOut = false;

// Cross-tab auth coordination state (in-memory only).
const AUTH_REFRESH_LOCK_NAME = 'codedead-iam-auth-refresh';
const AUTH_BROADCAST_CHANNEL_NAME = 'codedead-iam-auth-sync';
let authBroadcastChannel = null;
let lastSyncedSession = null;
let lastSyncedAt = 0;
let lastLoggedOutAt = 0;
let lastRefreshFailedAt = 0;
let lastSessionEstablishedAt = 0;
const syncWaiters = new Set();

let sessionCallbacks = {
  onRefreshed: null,
  onExpired: null,
  onLoggedOut: null,
};

function notifySyncWaiters(event) {
  for (const waiter of Array.from(syncWaiters)) {
    syncWaiters.delete(waiter);
    waiter(event);
  }
}

export function isTransientRefreshError(err) {
  const status = err?.response?.status;
  if (typeof status === 'number') {
    return status >= 500 || status === 429;
  }
  const code = err?.code;
  return code === 'ERR_NETWORK' || code === 'ECONNABORTED' || code === 'ETIMEDOUT';
}

function isStrictlyBefore(timestamp, threshold) {
  if (threshold <= 0) {
    return false;
  }
  return typeof timestamp !== 'number' || timestamp < threshold;
}

function isAtOrBefore(timestamp, threshold) {
  if (threshold <= 0) {
    return false;
  }
  return typeof timestamp !== 'number' || timestamp <= threshold;
}

function isWebLocksUnsupportedError(err) {
  return err?.name === 'SecurityError' || err?.name === 'NotSupportedError';
}

function handleBroadcastMessage(event) {
  const message = event?.data;
  if (!message || typeof message !== 'object') {
    return;
  }

  if (message.type === 'AUTH_REFRESHED' && message.payload?.access_token) {
    // Compare request start time (falling back to sentAt) fail-closed against lastLoggedOutAt so
    // an in-flight refresh started before/at logout can never resurrect a signed-out session.
    const originTime = typeof message.startedAt === 'number' ? message.startedAt : message.sentAt;
    if (
      isLoggingOut ||
      isAtOrBefore(originTime, lastLoggedOutAt) ||
      isStrictlyBefore(originTime, lastSessionEstablishedAt)
    ) {
      return;
    }
    // Advance authEpoch and discard any in-flight local refresh so a stale refresh response
    // cannot overwrite the newer cross-tab session or broadcast AUTH_REFRESH_FAILED.
    authEpoch += 1;
    refreshPromise = null;
    const incomingUserId = message.payload?.user?.id || null;
    if (
      message.established ||
      (activeSessionUserId && incomingUserId && activeSessionUserId !== incomingUserId)
    ) {
      sessionIdentityEpoch += 1;
    }
    if (incomingUserId) {
      activeSessionUserId = incomingUserId;
    }
    const completedAt = typeof message.sentAt === 'number' ? message.sentAt : Date.now();
    lastSyncedSession = message.payload;
    lastSyncedAt = Math.max(lastSyncedAt, completedAt);
    if (message.established) {
      lastSessionEstablishedAt = Math.max(lastSessionEstablishedAt, completedAt);
    }
    setAuthTokens({
      accessToken: message.payload.access_token,
      csrfToken: message.payload.csrf_token,
    });
    if (sessionCallbacks.onRefreshed) {
      sessionCallbacks.onRefreshed(message.payload);
    }
    notifySyncWaiters({ type: 'refreshed', data: message.payload });
  } else if (message.type === 'AUTH_LOGGED_OUT') {
    if (isStrictlyBefore(message.sentAt, lastSessionEstablishedAt)) {
      return;
    }
    const eventTime = typeof message.sentAt === 'number' ? message.sentAt : Date.now();
    lastSyncedSession = null;
    lastSyncedAt = 0;
    lastLoggedOutAt = Math.max(lastLoggedOutAt, eventTime);
    clearAuthTokens();
    if (sessionCallbacks.onLoggedOut) {
      sessionCallbacks.onLoggedOut();
    } else if (sessionCallbacks.onExpired) {
      sessionCallbacks.onExpired();
    }
    notifySyncWaiters({ type: 'logged_out' });
  } else if (message.type === 'AUTH_REFRESH_FAILED') {
    const failureOriginTime =
      typeof message.startedAt === 'number' ? message.startedAt : message.sentAt;
    if (
      isAtOrBefore(failureOriginTime, lastSessionEstablishedAt) ||
      isAtOrBefore(failureOriginTime, lastSyncedAt)
    ) {
      return;
    }
    const eventTime = typeof message.sentAt === 'number' ? message.sentAt : Date.now();
    lastSyncedSession = null;
    lastSyncedAt = 0;
    lastRefreshFailedAt = Math.max(lastRefreshFailedAt, eventTime);
    clearAuthTokens();
    if (sessionCallbacks.onExpired) {
      sessionCallbacks.onExpired();
    }
    notifySyncWaiters({ type: 'refresh_failed' });
  }
}

function ensureBroadcastChannel() {
  if (authBroadcastChannel) {
    return authBroadcastChannel;
  }
  if (typeof BroadcastChannel === 'undefined') {
    return null;
  }
  try {
    authBroadcastChannel = new BroadcastChannel(AUTH_BROADCAST_CHANNEL_NAME);
    authBroadcastChannel.onmessage = handleBroadcastMessage;
    return authBroadcastChannel;
  } catch {
    return null;
  }
}

export function broadcastAuthRefreshed(
  data,
  { established = false, sentAt = Date.now(), startedAt = sentAt } = {}
) {
  const channel = ensureBroadcastChannel();
  if (!channel || !data?.access_token) {
    return;
  }
  try {
    channel.postMessage({
      type: 'AUTH_REFRESHED',
      payload: data,
      established: Boolean(established),
      startedAt,
      sentAt,
    });
  } catch {
    // Ignore closed/unsupported channel errors.
  }
}

export function broadcastAuthLoggedOut() {
  authEpoch += 1;
  refreshPromise = null;
  lastSyncedSession = null;
  lastSyncedAt = 0;
  const now = Date.now();
  lastLoggedOutAt = now;
  const channel = ensureBroadcastChannel();
  if (!channel) {
    return;
  }
  try {
    channel.postMessage({ type: 'AUTH_LOGGED_OUT', sentAt: now });
  } catch {
    // Ignore closed/unsupported channel errors.
  }
}

function broadcastAuthRefreshFailed(startedAt = Date.now()) {
  lastSyncedSession = null;
  lastSyncedAt = 0;
  const now = Date.now();
  lastRefreshFailedAt = now;
  const channel = ensureBroadcastChannel();
  if (!channel) {
    return;
  }
  try {
    channel.postMessage({ type: 'AUTH_REFRESH_FAILED', startedAt, sentAt: now });
  } catch {
    // Ignore closed/unsupported channel errors.
  }
}

// Initialize cross-tab listener in browser environments so logout & refresh sync across tabs.
ensureBroadcastChannel();

export function setSessionCallbacks({ onRefreshed, onExpired, onLoggedOut = null }) {
  sessionCallbacks = { onRefreshed, onExpired, onLoggedOut };
  ensureBroadcastChannel();
}

export function setAuthTokens({ accessToken: nextAccess, csrfToken: nextCsrf }) {
  accessToken = nextAccess || null;
  if (nextCsrf !== undefined) {
    csrfTokenMemory = nextCsrf || null;
  }
}

export function establishAuthSession({
  accessToken: nextAccess,
  csrfToken: nextCsrf,
  userId = null,
}) {
  // Bump epoch and discard any in-flight startup refresh so a stale refresh cannot overwrite
  // or clear the freshly established login/register session.
  ensureBroadcastChannel();
  authEpoch += 1;
  sessionIdentityEpoch += 1;
  activeSessionUserId = userId || null;
  refreshPromise = null;
  isLoggingOut = false;
  lastSessionEstablishedAt = Date.now();
  setAuthTokens({ accessToken: nextAccess, csrfToken: nextCsrf });
}

export function getAccessToken() {
  return accessToken;
}

export function getCsrfToken() {
  return getCookie(CSRF_COOKIE_NAME) || csrfTokenMemory;
}

export function clearAuthTokens() {
  authEpoch += 1;
  sessionIdentityEpoch += 1;
  activeSessionUserId = null;
  refreshPromise = null;
  accessToken = null;
  csrfTokenMemory = null;
}

export function resetCrossTabSyncState() {
  authEpoch += 1;
  sessionIdentityEpoch += 1;
  activeSessionUserId = null;
  refreshPromise = null;
  isLoggingOut = false;
  lastSyncedSession = null;
  lastSyncedAt = 0;
  lastLoggedOutAt = 0;
  lastRefreshFailedAt = 0;
  lastSessionEstablishedAt = 0;
  syncWaiters.clear();
  if (authBroadcastChannel) {
    try {
      authBroadcastChannel.close();
    } catch {
      // Ignore close errors.
    }
    authBroadcastChannel = null;
  }
}

export async function coordinateAuthEstablishment(establishFn) {
  const webLocks =
    typeof navigator !== 'undefined' && typeof navigator.locks?.request === 'function'
      ? navigator.locks
      : null;

  if (!webLocks) {
    return establishFn();
  }

  try {
    return await webLocks.request(AUTH_REFRESH_LOCK_NAME, () => establishFn());
  } catch (err) {
    // Only fall back when Web Locks itself is unavailable (SecurityError/NotSupportedError);
    // rethrow API/application errors directly.
    if (isWebLocksUnsupportedError(err)) {
      return establishFn();
    }
    throw err;
  }
}

export async function coordinateLogout(logoutFn) {
  // Bump epoch before awaiting network so any in-flight refresh cannot resurrect the session.
  isLoggingOut = true;
  authEpoch += 1;
  sessionIdentityEpoch += 1;
  activeSessionUserId = null;
  refreshPromise = null;
  lastSyncedSession = null;
  lastSyncedAt = 0;
  lastLoggedOutAt = Date.now();

  const webLocks =
    typeof navigator !== 'undefined' && typeof navigator.locks?.request === 'function'
      ? navigator.locks
      : null;

  let finalized = false;
  const finalizeLogout = () => {
    if (finalized) return;
    finalized = true;
    clearAuthTokens();
    broadcastAuthLoggedOut();
    isLoggingOut = false;
  };

  const runLogout = async () => {
    try {
      await logoutFn();
    } finally {
      finalizeLogout();
    }
  };

  try {
    if (webLocks) {
      try {
        return await webLocks.request(AUTH_REFRESH_LOCK_NAME, runLogout);
      } catch (err) {
        if (isWebLocksUnsupportedError(err)) {
          return await runLogout();
        }
        throw err;
      }
    }
    return await runLogout();
  } finally {
    finalizeLogout();
  }
}

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  },
});

export const refreshClient = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  },
});

const AUTH_NO_REFRESH_PATHS = ['/auth/login', '/auth/register', '/auth/refresh', '/auth/logout'];

function shouldSkipRefresh(url = '') {
  if (typeof url !== 'string' || !url) {
    return false;
  }
  const pathOnly = url.split(/[?#]/)[0].replace(/\/+$/, '');
  return AUTH_NO_REFRESH_PATHS.some((path) => pathOnly === path || pathOnly.endsWith(path));
}

async function executeHttpRefresh() {
  const startEpoch = authEpoch;
  const startedAt = Date.now();
  const csrf = getCsrfToken();
  const headers = csrf ? { [CSRF_HEADER_NAME]: csrf } : {};
  const response = await refreshClient.post('/auth/refresh', {}, { headers });

  if (authEpoch !== startEpoch) {
    const aborted = new Error('Session signed out during token refresh');
    aborted.code = 'AUTH_ABORTED';
    throw aborted;
  }

  const data = response.data?.data;

  if (!data?.access_token) {
    throw new Error('Refresh response missing access token');
  }

  const refreshedUserId = data?.user?.id || null;
  if (activeSessionUserId && refreshedUserId && activeSessionUserId !== refreshedUserId) {
    sessionIdentityEpoch += 1;
  }
  if (refreshedUserId) {
    activeSessionUserId = refreshedUserId;
  }

  setAuthTokens({
    accessToken: data.access_token,
    csrfToken: data.csrf_token,
  });

  if (sessionCallbacks.onRefreshed) {
    sessionCallbacks.onRefreshed(data);
  }

  // Stamp completion time as sentAt (so contended tabs immediately reuse the new token) and
  // request start time as startedAt (so a refresh initiated before another tab's logout cannot
  // resurrect the logged-out session).
  broadcastAuthRefreshed(data, { startedAt, sentAt: Date.now() });
  return data;
}

function waitForBroadcastSync(timeoutMs = 50) {
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        syncWaiters.delete(onEvent);
        resolve(null);
      }
    }, timeoutMs);

    function onEvent(event) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve(event);
      }
    }

    syncWaiters.add(onEvent);
  });
}

async function runCoordinatedRefresh() {
  ensureBroadcastChannel();
  const webLocks =
    typeof navigator !== 'undefined' && typeof navigator.locks?.request === 'function'
      ? navigator.locks
      : null;

  if (!webLocks) {
    return executeHttpRefresh();
  }

  const startedAt = Date.now();
  const initialAccessToken = accessToken;

  // Fast path: if no other tab holds the refresh lock, execute immediately without delay.
  let immediateResult;
  try {
    immediateResult = await webLocks.request(
      AUTH_REFRESH_LOCK_NAME,
      { ifAvailable: true },
      async (lock) => {
        if (!lock) {
          return { contended: true };
        }
        const data = await executeHttpRefresh();
        return { contended: false, data };
      }
    );
  } catch (err) {
    if (isWebLocksUnsupportedError(err)) {
      return executeHttpRefresh();
    }
    throw err;
  }

  if (!immediateResult.contended) {
    return immediateResult.data;
  }

  // Another tab is actively rotating the refresh cookie. Wait for the lock to release
  // and reuse the freshly broadcast access token if one arrives, avoiding duplicate /refresh calls.
  try {
    return await webLocks.request(AUTH_REFRESH_LOCK_NAME, async () => {
      if (lastLoggedOutAt >= startedAt) {
        throw new Error('Session signed out in another tab');
      }
      if (lastRefreshFailedAt >= startedAt) {
        throw new Error('Session refresh failed in another tab');
      }
      if (
        lastSyncedSession?.access_token &&
        lastSyncedAt >= startedAt &&
        lastSyncedSession.access_token !== initialAccessToken
      ) {
        return lastSyncedSession;
      }

      const syncedEvent = await waitForBroadcastSync(250);
      if (syncedEvent?.type === 'refreshed' && syncedEvent.data?.access_token) {
        return syncedEvent.data;
      }
      if (syncedEvent?.type === 'logged_out' || lastLoggedOutAt >= startedAt) {
        throw new Error('Session signed out in another tab');
      }
      if (syncedEvent?.type === 'refresh_failed' || lastRefreshFailedAt >= startedAt) {
        throw new Error('Session refresh failed in another tab');
      }

      if (
        lastSyncedSession?.access_token &&
        lastSyncedAt >= startedAt &&
        lastSyncedSession.access_token !== initialAccessToken
      ) {
        return lastSyncedSession;
      }

      // Fallback: cookies have now been updated by the previous tab, so refreshing uses the new token.
      return executeHttpRefresh();
    });
  } catch (err) {
    if (isWebLocksUnsupportedError(err)) {
      return executeHttpRefresh();
    }
    throw err;
  }
}

export async function performTokenRefresh() {
  if (refreshPromise) {
    return refreshPromise;
  }

  const startEpoch = authEpoch;
  const refreshStartedAt = Date.now();
  const activePromise = (async () => {
    try {
      return await runCoordinatedRefresh();
    } catch (err) {
      if (err?.code === 'AUTH_ABORTED' || authEpoch !== startEpoch) {
        throw err;
      }
      if (!isTransientRefreshError(err)) {
        clearAuthTokens();
        const status = err?.response?.status;
        if (status === 400 || status === 401 || status === 403) {
          broadcastAuthRefreshFailed(refreshStartedAt);
        }
        if (sessionCallbacks.onExpired) {
          sessionCallbacks.onExpired();
        }
      }
      throw err;
    } finally {
      if (refreshPromise === activePromise) {
        refreshPromise = null;
      }
    }
  })();

  refreshPromise = activePromise;
  return activePromise;
}

apiClient.interceptors.request.use((config) => {
  const nextConfig = { ...config, headers: { ...(config.headers || {}) } };
  if (nextConfig._sessionIdentityEpoch === undefined) {
    nextConfig._sessionIdentityEpoch = sessionIdentityEpoch;
    nextConfig._sessionUserId = activeSessionUserId;
  }
  if (accessToken) {
    nextConfig.headers.Authorization = `Bearer ${accessToken}`;
  }
  const method = (nextConfig.method || 'get').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    const csrf = getCsrfToken();
    if (csrf) {
      nextConfig.headers[CSRF_HEADER_NAME] = csrf;
    }
  }
  return nextConfig;
});

function assertJsonApiResponse(response) {
  if (response.status === 204) {
    return response;
  }

  const contentType = String(
    response.headers?.['content-type'] || response.headers?.['Content-Type'] || ''
  ).toLowerCase();
  const isApiEnvelope =
    typeof response.data === 'object' &&
    response.data !== null &&
    Object.prototype.hasOwnProperty.call(response.data, 'success');

  if (!isApiEnvelope || (contentType && !contentType.includes('application/json'))) {
    const err = new Error('The API server is currently unavailable. Please try again shortly.');
    err.code = 'SERVICE_UNAVAILABLE';
    err.config = response.config;
    err.response = {
      status: 503,
      data: {
        success: false,
        error: {
          code: 'SERVICE_UNAVAILABLE',
          message: 'The API server is currently unavailable. Please try again shortly.',
        },
      },
    };
    return Promise.reject(err);
  }

  return response;
}

refreshClient.interceptors.response.use((response) => assertJsonApiResponse(response));

apiClient.interceptors.response.use(
  (response) => assertJsonApiResponse(response),
  async (error) => {
    const originalRequest = error.config;
    const status = error.response?.status;

    if (
      status !== 401 ||
      !originalRequest ||
      originalRequest._retry ||
      shouldSkipRefresh(originalRequest.url)
    ) {
      return Promise.reject(error);
    }

    // Never replay an in-flight request across an account/session switch (e.g. User B logging in
    // on another tab while User A's mutating request was in flight).
    if (
      originalRequest._sessionIdentityEpoch !== undefined &&
      originalRequest._sessionIdentityEpoch !== sessionIdentityEpoch
    ) {
      return Promise.reject(error);
    }

    // If another tab or concurrent request already rotated the access token for the SAME session
    // while this request was in flight, retry once with the fresh token before invoking /auth/refresh.
    const requestAuthHeader =
      originalRequest.headers?.Authorization || originalRequest.headers?.authorization;
    if (
      !originalRequest._staleTokenRetried &&
      accessToken &&
      requestAuthHeader &&
      requestAuthHeader !== `Bearer ${accessToken}`
    ) {
      originalRequest._staleTokenRetried = true;
      originalRequest.headers = {
        ...(originalRequest.headers || {}),
        Authorization: `Bearer ${accessToken}`,
      };
      return apiClient(originalRequest);
    }

    originalRequest._retry = true;

    try {
      const data = await performTokenRefresh();
      if (
        (originalRequest._sessionIdentityEpoch !== undefined &&
          originalRequest._sessionIdentityEpoch !== sessionIdentityEpoch) ||
        (originalRequest._sessionUserId &&
          data?.user?.id &&
          data.user.id !== originalRequest._sessionUserId)
      ) {
        return Promise.reject(error);
      }
      originalRequest.headers = {
        ...(originalRequest.headers || {}),
        Authorization: `Bearer ${data.access_token}`,
      };
      return apiClient(originalRequest);
    } catch (refreshError) {
      return Promise.reject(refreshError);
    }
  }
);
