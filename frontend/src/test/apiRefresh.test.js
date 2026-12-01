import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  apiClient,
  broadcastAuthLoggedOut,
  clearAuthTokens,
  coordinateLogout,
  establishAuthSession,
  getAccessToken,
  performTokenRefresh,
  refreshClient,
  resetCrossTabSyncState,
  setAuthTokens,
  setSessionCallbacks,
} from '../services/api';
import { extractApiError } from '../utils/errors';
import { groupPermissionsByResource } from '../utils/formatters';
import { resolvePostLoginRedirect } from '../utils/redirects';

describe('API Token Refresh Concurrency & Session Expiry Handling', () => {
  beforeEach(() => {
    resetCrossTabSyncState();
    clearAuthTokens();
    setSessionCallbacks({ onRefreshed: null, onExpired: null });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetCrossTabSyncState();
    clearAuthTokens();
  });

  it('stores access token only in memory and never writes to localStorage', () => {
    setAuthTokens({ accessToken: 'mem-token-1', csrfToken: 'csrf-1' });
    expect(getAccessToken()).toBe('mem-token-1');
    expect(window.localStorage.length).toBe(0);
    clearAuthTokens();
    expect(getAccessToken()).toBeNull();
  });

  it('coalesces concurrent 401 refresh requests into a single /auth/refresh call', async () => {
    const onRefreshed = vi.fn();
    setAuthTokens({ accessToken: 'expired-token', csrfToken: 'csrf-1' });
    setSessionCallbacks({ onRefreshed, onExpired: null });

    const refreshSpy = vi.spyOn(refreshClient, 'post').mockResolvedValue({
      data: {
        success: true,
        data: {
          access_token: 'fresh-token-999',
          csrf_token: 'csrf-2',
          user: { id: '1', email: 'a@b.com', roles: [] },
          permissions: ['users.read'],
        },
      },
    });

    const originalAdapter = apiClient.defaults.adapter;
    let callCount = 0;
    apiClient.defaults.adapter = async (config) => {
      callCount += 1;
      if (config.headers.Authorization === 'Bearer expired-token') {
        const error = new Error('Unauthorized');
        error.config = config;
        error.response = { status: 401, data: { error: { code: 'TOKEN_EXPIRED' } } };
        throw error;
      }
      return {
        data: { success: true, data: { ok: true, auth: config.headers.Authorization } },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    };

    try {
      const [r1, r2] = await Promise.all([apiClient.get('/users'), apiClient.get('/roles')]);
      expect(refreshSpy).toHaveBeenCalledTimes(1);
      expect(onRefreshed).toHaveBeenCalledTimes(1);
      expect(getAccessToken()).toBe('fresh-token-999');
      expect(r1.data.data.auth).toBe('Bearer fresh-token-999');
      expect(r2.data.data.auth).toBe('Bearer fresh-token-999');
      expect(callCount).toBe(4);
    } finally {
      apiClient.defaults.adapter = originalAdapter;
    }
  });

  it('invokes onExpired and clears tokens when refresh fails', async () => {
    const onExpired = vi.fn();
    setAuthTokens({ accessToken: 'stale-token', csrfToken: 'csrf-1' });
    setSessionCallbacks({ onRefreshed: null, onExpired });

    vi.spyOn(refreshClient, 'post').mockRejectedValue(new Error('Refresh rejected'));

    await expect(performTokenRefresh()).rejects.toThrow('Refresh rejected');

    expect(getAccessToken()).toBeNull();
    expect(onExpired).toHaveBeenCalledTimes(1);
  });

  it('does not trigger infinite refresh loops on /auth/login 401 errors', async () => {
    const onExpired = vi.fn();
    setSessionCallbacks({ onRefreshed: null, onExpired });

    const originalAdapter = apiClient.defaults.adapter;
    apiClient.defaults.adapter = async (config) => {
      const error = new Error('Unauthorized');
      error.config = config;
      error.response = { status: 401, data: { error: { code: 'INVALID_CREDENTIALS' } } };
      throw error;
    };

    try {
      await expect(
        apiClient.post('/auth/login', { email: 'a@b.com', password: 'x' })
      ).rejects.toThrow();
      expect(onExpired).not.toHaveBeenCalled();
    } finally {
      apiClient.defaults.adapter = originalAdapter;
    }
  });

  it('rejects non-JSON HTML SPA fallback responses as SERVICE_UNAVAILABLE', async () => {
    const originalAdapter = apiClient.defaults.adapter;
    apiClient.defaults.adapter = async (config) => ({
      data: '<!doctype html><html lang="en"><body>SPA fallback</body></html>',
      status: 200,
      statusText: 'OK',
      headers: { 'content-type': 'text/html' },
      config,
    });

    try {
      await expect(apiClient.get('/users?search=john')).rejects.toMatchObject({
        code: 'SERVICE_UNAVAILABLE',
        response: { status: 503 },
      });
    } finally {
      apiClient.defaults.adapter = originalAdapter;
    }
  });

  it('maps 502/503/504 gateway errors and timeouts to clear user-facing messages', () => {
    expect(extractApiError({ response: { status: 502, data: 'Bad Gateway' } })).toMatchObject({
      code: 'SERVICE_UNAVAILABLE',
      message: 'The API server is currently unavailable. Please try again shortly.',
    });
    expect(
      extractApiError({ code: 'ECONNABORTED', message: 'timeout of 15000ms exceeded' })
    ).toMatchObject({
      code: 'REQUEST_TIMEOUT',
    });
    expect(extractApiError({ code: 'ERR_NETWORK', message: 'Network Error' })).toMatchObject({
      code: 'NETWORK_ERROR',
    });
    expect(
      extractApiError({
        response: {
          status: 409,
          data: {
            code: 'LAST_SUPER_ADMIN_PROTECTED',
            message: 'Cannot delete the last active Super Administrator account',
          },
        },
      })
    ).toMatchObject({
      code: 'LAST_SUPER_ADMIN_PROTECTED',
      message: 'Cannot delete the last active Super Administrator account',
      status: 409,
    });
    expect(
      extractApiError({
        response: {
          status: 409,
          data: JSON.stringify({
            success: false,
            error: {
              code: 'LAST_SUPER_ADMIN_PROTECTED',
              message: 'Cannot delete the last active Super Administrator account',
            },
          }),
        },
      })
    ).toMatchObject({
      code: 'LAST_SUPER_ADMIN_PROTECTED',
      message: 'Cannot delete the last active Super Administrator account',
      status: 409,
    });
  });

  it('reuses a cross-tab broadcast refresh when navigator.locks reports contention', async () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    const originalLocks = navigator.locks;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();

    const syncedPayload = {
      access_token: 'synced-from-tab-1',
      csrf_token: 'csrf-from-tab-1',
      user: { id: 'u1', email: 'admin@example.com', roles: [] },
      permissions: ['users.read'],
    };

    Object.defineProperty(navigator, 'locks', {
      configurable: true,
      value: {
        request: vi.fn(async (_name, optionsOrCb, maybeCb) => {
          if (typeof optionsOrCb === 'object' && optionsOrCb?.ifAvailable) {
            // Simulate another tab holding the lock right now
            return maybeCb(null);
          }
          const cb = typeof optionsOrCb === 'function' ? optionsOrCb : maybeCb;
          // Simulate Tab 1 broadcasting its fresh session right as it releases the lock
          const tab1Channel = new FakeBroadcastChannel('codedead-iam-auth-sync');
          tab1Channel.postMessage({ type: 'AUTH_REFRESHED', payload: syncedPayload });
          return cb({});
        }),
      },
    });

    const refreshSpy = vi.spyOn(refreshClient, 'post');
    const onRefreshed = vi.fn();
    setAuthTokens({ accessToken: 'old-token', csrfToken: 'old-csrf' });
    setSessionCallbacks({ onRefreshed, onExpired: null });

    try {
      const result = await performTokenRefresh();
      expect(result.access_token).toBe('synced-from-tab-1');
      expect(getAccessToken()).toBe('synced-from-tab-1');
      expect(refreshSpy).not.toHaveBeenCalled();
      expect(onRefreshed).toHaveBeenCalledWith(syncedPayload);
    } finally {
      globalThis.BroadcastChannel = originalBC;
      Object.defineProperty(navigator, 'locks', { configurable: true, value: originalLocks });
    }
  });

  it('clears tokens and triggers onExpired when another tab broadcasts AUTH_LOGGED_OUT', () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();
    const onExpired = vi.fn();

    try {
      setAuthTokens({ accessToken: 'active-token', csrfToken: 'csrf-1' });
      setSessionCallbacks({ onRefreshed: null, onExpired });

      const otherTab = new FakeBroadcastChannel('codedead-iam-auth-sync');
      otherTab.postMessage({ type: 'AUTH_LOGGED_OUT' });

      expect(getAccessToken()).toBeNull();
      expect(onExpired).toHaveBeenCalledTimes(1);
    } finally {
      globalThis.BroadcastChannel = originalBC;
    }
  });

  it('retries late 401 with an already-rotated access token without triggering another /auth/refresh', async () => {
    setAuthTokens({ accessToken: 'token-v2', csrfToken: 'csrf-2' });
    const refreshSpy = vi.spyOn(refreshClient, 'post');

    const originalAdapter = apiClient.defaults.adapter;
    let attempts = 0;
    apiClient.defaults.adapter = async (config) => {
      attempts += 1;
      if (attempts === 1) {
        const error = new Error('Unauthorized');
        error.config = {
          ...config,
          headers: { ...config.headers, Authorization: 'Bearer token-v1' },
        };
        error.response = { status: 401, data: { error: { code: 'TOKEN_EXPIRED' } } };
        throw error;
      }
      return {
        data: { success: true, data: { auth: config.headers.Authorization } },
        status: 200,
        statusText: 'OK',
        headers: {},
        config,
      };
    };

    try {
      const res = await apiClient.get('/users');
      expect(refreshSpy).not.toHaveBeenCalled();
      expect(res.data.data.auth).toBe('Bearer token-v2');
    } finally {
      apiClient.defaults.adapter = originalAdapter;
    }
  });

  it('aborts contended refresh immediately when AUTH_LOGGED_OUT arrived before acquiring lock', async () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    const originalLocks = navigator.locks;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();

    Object.defineProperty(navigator, 'locks', {
      configurable: true,
      value: {
        request: vi.fn(async (_name, optionsOrCb, maybeCb) => {
          if (typeof optionsOrCb === 'object' && optionsOrCb?.ifAvailable) {
            return maybeCb(null);
          }
          const cb = typeof optionsOrCb === 'function' ? optionsOrCb : maybeCb;
          const otherTab = new FakeBroadcastChannel('codedead-iam-auth-sync');
          otherTab.postMessage({ type: 'AUTH_LOGGED_OUT' });
          return cb({});
        }),
      },
    });

    const refreshSpy = vi.spyOn(refreshClient, 'post');
    setAuthTokens({ accessToken: 'old-token', csrfToken: 'old-csrf' });

    try {
      await expect(performTokenRefresh()).rejects.toThrow(/signed out/i);
      expect(refreshSpy).not.toHaveBeenCalled();
    } finally {
      globalThis.BroadcastChannel = originalBC;
      Object.defineProperty(navigator, 'locks', { configurable: true, value: originalLocks });
    }
  });

  it('aborts applying a late refresh response if logout occurred while refresh was in flight', async () => {
    const onRefreshed = vi.fn();
    const onExpired = vi.fn();
    setAuthTokens({ accessToken: 'old-token', csrfToken: 'csrf-1' });
    setSessionCallbacks({ onRefreshed, onExpired });

    let resolveRefresh;
    vi.spyOn(refreshClient, 'post').mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveRefresh = resolve;
        })
    );

    const pendingRefresh = performTokenRefresh();

    // User clicks Log Out while /auth/refresh is still in flight
    clearAuthTokens();
    broadcastAuthLoggedOut();

    resolveRefresh({
      data: {
        success: true,
        data: {
          access_token: 'resurrected-token',
          csrf_token: 'csrf-2',
          user: { id: 'u1', email: 'a@b.com', roles: [] },
          permissions: ['users.read'],
        },
      },
    });

    await expect(pendingRefresh).rejects.toThrow(/signed out/i);
    expect(getAccessToken()).toBeNull();
    expect(onRefreshed).not.toHaveBeenCalled();
  });

  it('does not clear tokens or log out on transient 503/network errors during refresh', async () => {
    const onExpired = vi.fn();
    setAuthTokens({ accessToken: 'still-valid-token', csrfToken: 'csrf-1' });
    setSessionCallbacks({ onRefreshed: null, onExpired });

    const transientErr = new Error('Service Unavailable');
    transientErr.response = { status: 503 };
    vi.spyOn(refreshClient, 'post').mockRejectedValue(transientErr);

    await expect(performTokenRefresh()).rejects.toThrow('Service Unavailable');

    expect(getAccessToken()).toBe('still-valid-token');
    expect(onExpired).not.toHaveBeenCalled();
  });

  it('safely groups permissions whose resource matches Object.prototype property names', () => {
    const grouped = groupPermissionsByResource([
      { id: '1', resource: 'constructor', action: 'read' },
      { id: '2', resource: 'toString', action: 'write' },
    ]);
    expect(grouped).toEqual([
      { resource: 'constructor', items: [{ id: '1', resource: 'constructor', action: 'read' }] },
      { resource: 'toString', items: [{ id: '2', resource: 'toString', action: 'write' }] },
    ]);
  });

  it('refreshes expired access token and retries POST /auth/logout-all instead of skipping refresh', async () => {
    setAuthTokens({ accessToken: 'expired-token', csrfToken: 'csrf-1' });

    const refreshSpy = vi.spyOn(refreshClient, 'post').mockResolvedValue({
      data: {
        success: true,
        data: {
          access_token: 'fresh-token-for-logout-all',
          csrf_token: 'csrf-2',
          user: { id: 'u1', email: 'a@b.com', roles: [] },
          permissions: ['profile.read'],
        },
      },
    });

    const originalAdapter = apiClient.defaults.adapter;
    apiClient.defaults.adapter = async (config) => {
      if (config.headers.Authorization === 'Bearer expired-token') {
        const error = new Error('Unauthorized');
        error.config = config;
        error.response = { status: 401, data: { error: { code: 'TOKEN_EXPIRED' } } };
        throw error;
      }
      return {
        data: { success: true, data: { auth: config.headers.Authorization } },
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': 'application/json' },
        config,
      };
    };

    try {
      const res = await apiClient.post('/auth/logout-all');
      expect(refreshSpy).toHaveBeenCalledTimes(1);
      expect(res.data.data.auth).toBe('Bearer fresh-token-for-logout-all');
    } finally {
      apiClient.defaults.adapter = originalAdapter;
    }
  });

  it('treats HTML 200 OK fallback on refreshClient as transient 503 without clearing active tokens', async () => {
    const onExpired = vi.fn();
    setAuthTokens({ accessToken: 'still-valid', csrfToken: 'csrf-1' });
    setSessionCallbacks({ onRefreshed: null, onExpired });

    const originalAdapter = refreshClient.defaults.adapter;
    refreshClient.defaults.adapter = async (config) => ({
      data: '<!doctype html><html><body>SPA fallback</body></html>',
      status: 200,
      statusText: 'OK',
      headers: { 'content-type': 'text/html' },
      config,
    });

    try {
      await expect(performTokenRefresh()).rejects.toMatchObject({
        code: 'SERVICE_UNAVAILABLE',
        response: { status: 503 },
      });
      expect(getAccessToken()).toBe('still-valid');
      expect(onExpired).not.toHaveBeenCalled();
    } finally {
      refreshClient.defaults.adapter = originalAdapter;
    }
  });

  it('prevents an in-flight failed startup refresh from wiping a freshly established login session', async () => {
    const onExpired = vi.fn();
    setSessionCallbacks({ onRefreshed: null, onExpired });

    let rejectRefresh;
    vi.spyOn(refreshClient, 'post').mockImplementation(
      () =>
        new Promise((_resolve, reject) => {
          rejectRefresh = reject;
        })
    );

    const pendingRefresh = performTokenRefresh();

    // User completes login while startup refresh is still in flight
    establishAuthSession({ accessToken: 'fresh-login-token', csrfToken: 'fresh-csrf' });

    const err = new Error('Old refresh cookie expired');
    err.response = { status: 401 };
    rejectRefresh(err);

    await expect(pendingRefresh).rejects.toThrow('Old refresh cookie expired');
    expect(getAccessToken()).toBe('fresh-login-token');
    expect(onExpired).not.toHaveBeenCalled();
  });

  it('ignores stale AUTH_REFRESHED broadcasts sent prior to local logout', () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();
    const onRefreshed = vi.fn();

    try {
      setSessionCallbacks({ onRefreshed, onExpired: null });
      const sentBeforeLogout = Date.now() - 500;
      broadcastAuthLoggedOut();

      const otherTab = new FakeBroadcastChannel('codedead-iam-auth-sync');
      otherTab.postMessage({
        type: 'AUTH_REFRESHED',
        sentAt: sentBeforeLogout,
        payload: {
          access_token: 'stale-resurrected-token',
          csrf_token: 'stale-csrf',
          user: { id: 'u1', email: 'a@b.com', roles: [] },
          permissions: [],
        },
      });

      expect(getAccessToken()).toBeNull();
      expect(onRefreshed).not.toHaveBeenCalled();
    } finally {
      globalThis.BroadcastChannel = originalBC;
    }
  });

  it('normalizes post-login redirect paths case-insensitively, blocks auth subpaths, and rejects control chars', () => {
    expect(resolvePostLoginRedirect({ pathname: '/Login/' }, ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect({ pathname: '/login/callback' }, ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect({ pathname: '/register/org' }, ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect({ pathname: '/users\r\n' }, ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect({ pathname: '/Users/' }, [])).toBe('/');
    expect(resolvePostLoginRedirect({ pathname: '/Users/' }, ['users.read'])).toBe('/Users/');
    expect(resolvePostLoginRedirect({ pathname: '//evil.com' }, ['users.read'])).toBe('/');
  });

  it('resets logout state and clears tokens even if navigator.locks.request rejects', async () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    const originalLocks = navigator.locks;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();

    Object.defineProperty(navigator, 'locks', {
      configurable: true,
      value: {
        request: vi.fn().mockRejectedValue(new Error('SecurityError: locks unavailable')),
      },
    });

    const onRefreshed = vi.fn();
    setAuthTokens({ accessToken: 'active-token', csrfToken: 'csrf-1' });
    setSessionCallbacks({ onRefreshed, onExpired: null });

    try {
      await expect(coordinateLogout(() => Promise.resolve())).rejects.toThrow(/locks unavailable/i);
      expect(getAccessToken()).toBeNull();

      // Subsequent AUTH_REFRESHED broadcast from another tab must NOT be permanently ignored
      const otherTab = new FakeBroadcastChannel('codedead-iam-auth-sync');
      otherTab.postMessage({
        type: 'AUTH_REFRESHED',
        sentAt: Date.now() + 10,
        payload: {
          access_token: 'next-session-token',
          csrf_token: 'next-csrf',
          user: { id: 'u2', email: 'b@b.com', roles: [] },
          permissions: [],
        },
      });
      expect(getAccessToken()).toBe('next-session-token');
      expect(onRefreshed).toHaveBeenCalledTimes(1);
    } finally {
      globalThis.BroadcastChannel = originalBC;
      Object.defineProperty(navigator, 'locks', { configurable: true, value: originalLocks });
    }
  });

  it('ignores stale AUTH_REFRESHED, AUTH_LOGGED_OUT, and AUTH_REFRESH_FAILED broadcasts sent prior to establishAuthSession', () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();
    const onRefreshed = vi.fn();
    const onExpired = vi.fn();
    const onLoggedOut = vi.fn();

    try {
      setSessionCallbacks({ onRefreshed, onExpired, onLoggedOut });
      const sentBeforeLogin = Date.now() - 500;
      establishAuthSession({ accessToken: 'brand-new-session', csrfToken: 'brand-new-csrf' });

      const otherTab = new FakeBroadcastChannel('codedead-iam-auth-sync');
      otherTab.postMessage({
        type: 'AUTH_REFRESHED',
        sentAt: sentBeforeLogin,
        payload: {
          access_token: 'old-tab-token',
          csrf_token: 'old-csrf',
          user: { id: 'old-user', email: 'old@example.com', roles: [] },
          permissions: [],
        },
      });
      otherTab.postMessage({ type: 'AUTH_REFRESH_FAILED', sentAt: sentBeforeLogin });
      otherTab.postMessage({ type: 'AUTH_LOGGED_OUT', sentAt: sentBeforeLogin });

      expect(getAccessToken()).toBe('brand-new-session');
      expect(onRefreshed).not.toHaveBeenCalled();
      expect(onExpired).not.toHaveBeenCalled();
      expect(onLoggedOut).not.toHaveBeenCalled();
    } finally {
      globalThis.BroadcastChannel = originalBC;
    }
  });

  it('aborts an in-flight refresh when another tab broadcasts AUTH_REFRESHED (prevents clobbering new login)', async () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();

    const onRefreshed = vi.fn();
    const onExpired = vi.fn();
    setAuthTokens({ accessToken: 'old-tab-token', csrfToken: 'old-csrf' });
    setSessionCallbacks({ onRefreshed, onExpired });

    let rejectStaleRefresh;
    vi.spyOn(refreshClient, 'post').mockImplementation(
      () =>
        new Promise((_resolve, reject) => {
          rejectStaleRefresh = reject;
        })
    );

    try {
      const pendingRefresh = performTokenRefresh();

      const tabA = new FakeBroadcastChannel('codedead-iam-auth-sync');
      tabA.postMessage({
        type: 'AUTH_REFRESHED',
        established: true,
        sentAt: Date.now() + 10,
        payload: {
          access_token: 'tab-a-new-login-token',
          csrf_token: 'tab-a-new-csrf',
          user: { id: 'u-new', email: 'new@example.com', roles: [] },
          permissions: ['profile.read'],
        },
      });

      const err = new Error('Old token revoked');
      err.response = { status: 401 };
      rejectStaleRefresh(err);

      await expect(pendingRefresh).rejects.toThrow('Old token revoked');
      expect(getAccessToken()).toBe('tab-a-new-login-token');
      expect(onExpired).not.toHaveBeenCalled();
    } finally {
      globalThis.BroadcastChannel = originalBC;
    }
  });

  it('canonicalizes string redirect paths with query strings and dot segments', () => {
    expect(resolvePostLoginRedirect('/login?next=/users', ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect('/users/../login', ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect('/users?page=2', [])).toBe('/');
    expect(resolvePostLoginRedirect('/users?page=2', ['users.read'])).toBe('/users?page=2');
  });

  it('blocks protocol-relative dot-segment and percent-encoding redirect bypasses', () => {
    expect(resolvePostLoginRedirect('/.//evil.com', ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect('/a/..//evil.com', ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect('/%2e//evil.com', ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect('/a/%2e%2e//evil.com', ['users.read'])).toBe('/');
    expect(
      resolvePostLoginRedirect({ pathname: '/', search: '..//evil.com' }, ['users.read'])
    ).toBe('/');
    expect(resolvePostLoginRedirect('/%6cogin', ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect('/%75sers', [])).toBe('/');
    expect(resolvePostLoginRedirect('/%75sers', ['users.read'])).toBe('/%75sers');
    expect(resolvePostLoginRedirect('/%E0%A4%A', ['users.read'])).toBe('/');
    expect(resolvePostLoginRedirect('/users', null)).toBe('/');
  });

  it('does not replay an in-flight 401 request under a different user after cross-tab login', async () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();

    const originalAdapter = apiClient.defaults.adapter;
    const seenAuthHeaders = [];
    const tabA = new FakeBroadcastChannel('codedead-iam-auth-sync');

    try {
      establishAuthSession({
        accessToken: 'user-a-token',
        csrfToken: 'user-a-csrf',
        userId: 'user-a',
      });

      apiClient.defaults.adapter = vi.fn(async (config) => {
        seenAuthHeaders.push(config.headers.Authorization);
        if (seenAuthHeaders.length === 1) {
          // User B signs in on another tab while User A's request is in flight.
          tabA.postMessage({
            type: 'AUTH_REFRESHED',
            established: true,
            sentAt: Date.now() + 10,
            payload: {
              access_token: 'user-b-token',
              csrf_token: 'user-b-csrf',
              user: { id: 'user-b', email: 'b@example.com', roles: [] },
              permissions: ['users.delete'],
            },
          });
          const err = new Error('Unauthorized');
          err.config = config;
          err.response = { status: 401, data: { success: false } };
          throw err;
        }
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          data: { success: true, data: {} },
          config,
        };
      });

      await expect(apiClient.delete('/users/victim')).rejects.toThrow('Unauthorized');
      expect(seenAuthHeaders).toEqual(['Bearer user-a-token']);
      expect(getAccessToken()).toBe('user-b-token');
    } finally {
      apiClient.defaults.adapter = originalAdapter;
      globalThis.BroadcastChannel = originalBC;
    }
  });

  it('processes AUTH_LOGGED_OUT even after a delayed AUTH_REFRESHED delivery or same-ms tick', () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();
    const onLoggedOut = vi.fn();
    setSessionCallbacks({ onRefreshed: vi.fn(), onExpired: vi.fn(), onLoggedOut });

    try {
      const otherTab = new FakeBroadcastChannel('codedead-iam-auth-sync');
      const loginSentAt = Date.now() - 50;
      const logoutSentAt = loginSentAt + 20;

      // Delayed delivery of AUTH_REFRESHED (sent 50ms ago, received now)
      otherTab.postMessage({
        type: 'AUTH_REFRESHED',
        established: true,
        sentAt: loginSentAt,
        payload: {
          access_token: 'delayed-token',
          csrf_token: 'delayed-csrf',
          user: { id: 'u1', email: 'u1@example.com', roles: [] },
          permissions: [],
        },
      });
      expect(getAccessToken()).toBe('delayed-token');

      // AUTH_LOGGED_OUT sent 20ms after login (still older than Date.now()) must NOT be dropped
      otherTab.postMessage({
        type: 'AUTH_LOGGED_OUT',
        sentAt: logoutSentAt,
      });
      expect(getAccessToken()).toBeNull();
      expect(onLoggedOut).toHaveBeenCalledTimes(1);
    } finally {
      globalThis.BroadcastChannel = originalBC;
    }
  });

  it('falls back to executing logoutFn directly when Web Locks throws SecurityError', async () => {
    const originalLocks = navigator.locks;
    const secErr = new DOMException('Locks disallowed in opaque origin', 'SecurityError');
    Object.defineProperty(navigator, 'locks', {
      configurable: true,
      value: { request: vi.fn().mockRejectedValue(secErr) },
    });

    const logoutFn = vi.fn().mockResolvedValue(undefined);
    setAuthTokens({ accessToken: 'active-token', csrfToken: 'csrf-1' });

    try {
      await coordinateLogout(logoutFn);
      expect(logoutFn).toHaveBeenCalledTimes(1);
      expect(getAccessToken()).toBeNull();
    } finally {
      Object.defineProperty(navigator, 'locks', { configurable: true, value: originalLocks });
    }
  });

  it('rejects AUTH_REFRESHED started at/before logout and prevents stale AUTH_REFRESH_FAILED from wiping a newer refresh', () => {
    const channels = [];
    class FakeBroadcastChannel {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        channels.push(this);
      }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name && typeof ch.onmessage === 'function') {
            ch.onmessage({ data });
          }
        }
      }
      close() {}
    }

    const originalBC = globalThis.BroadcastChannel;
    globalThis.BroadcastChannel = FakeBroadcastChannel;
    resetCrossTabSyncState();
    const onRefreshed = vi.fn();
    const onExpired = vi.fn();
    setSessionCallbacks({ onRefreshed, onExpired });

    try {
      const otherTab = new FakeBroadcastChannel('codedead-iam-auth-sync');
      const now = Date.now();

      // 1. Tab A refreshes (started at now, completed at now + 50).
      otherTab.postMessage({
        type: 'AUTH_REFRESHED',
        startedAt: now,
        sentAt: now + 50,
        payload: {
          access_token: 'fresh-session-token',
          csrf_token: 'fresh-csrf',
          user: { id: 'u1', email: 'u1@example.com', roles: [] },
          permissions: [],
        },
      });
      expect(getAccessToken()).toBe('fresh-session-token');

      // 2. An older refresh from Tab C (started at now - 10, failed at now + 60) must NOT wipe the newer session.
      otherTab.postMessage({
        type: 'AUTH_REFRESH_FAILED',
        startedAt: now - 10,
        sentAt: now + 60,
      });
      expect(getAccessToken()).toBe('fresh-session-token');
      expect(onExpired).not.toHaveBeenCalled();

      // 3. Logout at now + 70; a late AUTH_REFRESHED whose startedAt <= logout time must fail closed.
      otherTab.postMessage({
        type: 'AUTH_LOGGED_OUT',
        sentAt: now + 70,
      });
      expect(getAccessToken()).toBeNull();

      otherTab.postMessage({
        type: 'AUTH_REFRESHED',
        startedAt: now + 70,
        sentAt: now + 90,
        payload: {
          access_token: 'resurrected-token',
          csrf_token: 'resurrected-csrf',
          user: { id: 'u1', email: 'u1@example.com', roles: [] },
          permissions: [],
        },
      });
      expect(getAccessToken()).toBeNull();
    } finally {
      globalThis.BroadcastChannel = originalBC;
    }
  });
});
