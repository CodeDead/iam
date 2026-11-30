import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { modals } from '@mantine/modals';
import { authService } from '../services/authService';
import {
  broadcastAuthLoggedOut,
  clearAuthTokens,
  getCsrfToken,
  isTransientRefreshError,
  setSessionCallbacks,
} from '../services/api';
import { AuthContext } from './contextInstances';

const DISMISSED_REUSE_ALERT_PREFIX = 'codedead_iam_dismissed_token_reuse_alert';

function clearStoredUiAlerts() {
  for (const storageName of ['sessionStorage', 'localStorage']) {
    try {
      const storage = window[storageName];
      if (!storage) continue;
      for (let i = storage.length - 1; i >= 0; i -= 1) {
        const key = storage.key(i);
        if (key && key.startsWith(DISMISSED_REUSE_ALERT_PREFIX)) {
          storage.removeItem(key);
        }
      }
    } catch {
      // Ignore storage access errors in privacy-restricted environments.
    }
  }
}

const AuthProvider = ({ children, initialSession = null, skipRestore = false }) => {
  const [user, setUser] = useState(initialSession?.user || null);
  const [permissions, setPermissions] = useState(initialSession?.permissions || []);
  const [shouldRestoreOnMount] = useState(
    () => !initialSession && !skipRestore && Boolean(getCsrfToken())
  );
  const [isLoading, setIsLoading] = useState(shouldRestoreOnMount);
  const [wasLoggedOut, setWasLoggedOut] = useState(false);
  const prevUserIdRef = useRef(initialSession?.user?.id || null);
  const sessionGenerationRef = useRef(0);

  const applySession = useCallback((sessionData) => {
    sessionGenerationRef.current += 1;
    const nextUser = sessionData?.user || null;
    if (prevUserIdRef.current && nextUser?.id && prevUserIdRef.current !== nextUser.id) {
      modals.closeAll();
    }
    prevUserIdRef.current = nextUser?.id || null;
    setWasLoggedOut(false);
    setUser(nextUser);
    setPermissions(sessionData?.permissions || []);
  }, []);

  const clearSession = useCallback(() => {
    sessionGenerationRef.current += 1;
    modals.closeAll();
    prevUserIdRef.current = null;
    clearAuthTokens();
    clearStoredUiAlerts();
    setUser(null);
    setPermissions([]);
  }, []);

  useEffect(() => {
    setSessionCallbacks({
      onRefreshed: (data) => applySession(data),
      onExpired: () => clearSession(),
      onLoggedOut: () => {
        setWasLoggedOut(true);
        clearSession();
      },
    });
    return () => {
      setSessionCallbacks({ onRefreshed: null, onExpired: null, onLoggedOut: null });
    };
  }, [applySession, clearSession]);

  useEffect(() => {
    if (!shouldRestoreOnMount) {
      return;
    }

    let cancelled = false;
    const startGeneration = sessionGenerationRef.current;
    (async () => {
      try {
        const refreshed = await authService.refresh();
        if (!cancelled && sessionGenerationRef.current === startGeneration) {
          applySession(refreshed);
        }
      } catch (err) {
        if (
          !cancelled &&
          sessionGenerationRef.current === startGeneration &&
          !isTransientRefreshError(err)
        ) {
          clearSession();
        }
      } finally {
        if (!cancelled) {
          setIsLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [applySession, clearSession, shouldRestoreOnMount]);

  const login = useCallback(
    async (credentials) => {
      const data = await authService.login(credentials);
      applySession(data);
      return data;
    },
    [applySession]
  );

  const register = useCallback(
    async (payload) => {
      const data = await authService.register(payload);
      if (data?.access_token) {
        applySession(data);
      }
      return data;
    },
    [applySession]
  );

  const endSession = useCallback(
    ({ broadcast = true } = {}) => {
      setWasLoggedOut(true);
      clearSession();
      if (broadcast) {
        broadcastAuthLoggedOut();
      }
    },
    [clearSession]
  );

  const logout = useCallback(async () => {
    try {
      await authService.logout();
    } catch {
      // Always clear local session and allow redirect even if the logout request fails.
    } finally {
      // authService.logout() already clears tokens and broadcasts AUTH_LOGGED_OUT via coordinateLogout.
      endSession({ broadcast: false });
    }
  }, [endSession]);

  const logoutAll = useCallback(async () => {
    // Only clear the local session once the server confirms all remote sessions were revoked;
    // on failure, keep the user signed in so the error alert remains visible for retry.
    await authService.logoutAll();
    endSession();
  }, [endSession]);

  const refreshProfile = useCallback(async () => {
    const data = await authService.me();
    applySession(data);
    return data;
  }, [applySession]);

  const value = useMemo(
    () => ({
      user,
      permissions,
      isAuthenticated: Boolean(user),
      isLoading,
      wasLoggedOut,
      login,
      register,
      logout,
      logoutAll,
      endSession,
      refreshProfile,
      updateUser: setUser,
    }),
    [
      user,
      permissions,
      isLoading,
      wasLoggedOut,
      login,
      register,
      logout,
      logoutAll,
      endSession,
      refreshProfile,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export default AuthProvider;
