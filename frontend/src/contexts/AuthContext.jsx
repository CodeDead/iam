import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { modals } from '@mantine/modals';
import { authService } from '../services/authService';
import {
  broadcastAuthLoggedOut,
  clearAuthTokens,
  getCsrfToken,
  setSessionCallbacks,
} from '../services/api';
import { AuthContext } from './contextInstances';

const AuthProvider = ({ children, initialSession = null, skipRestore = false }) => {
  const [user, setUser] = useState(initialSession?.user || null);
  const [permissions, setPermissions] = useState(initialSession?.permissions || []);
  const shouldRestoreOnMount = !initialSession && !skipRestore && Boolean(getCsrfToken());
  const [isLoading, setIsLoading] = useState(shouldRestoreOnMount);
  const [wasLoggedOut, setWasLoggedOut] = useState(false);
  const prevUserIdRef = useRef(initialSession?.user?.id || null);

  const applySession = useCallback((sessionData) => {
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
    modals.closeAll();
    prevUserIdRef.current = null;
    clearAuthTokens();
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
    (async () => {
      try {
        const refreshed = await authService.refresh();
        if (!cancelled) {
          applySession(refreshed);
        }
      } catch {
        if (!cancelled) {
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

  const endSession = useCallback(() => {
    setWasLoggedOut(true);
    clearSession();
    broadcastAuthLoggedOut();
  }, [clearSession]);

  const logout = useCallback(async () => {
    try {
      await authService.logout();
    } catch {
      // Always clear local session and allow redirect even if the logout request fails.
    } finally {
      endSession();
    }
  }, [endSession]);

  const logoutAll = useCallback(async () => {
    try {
      await authService.logoutAll();
    } finally {
      endSession();
    }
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
