import {
  apiClient,
  broadcastAuthRefreshed,
  coordinateAuthEstablishment,
  coordinateLogout,
  establishAuthSession,
  performTokenRefresh,
} from './api';

export const authService = {
  async register(payload) {
    return coordinateAuthEstablishment(async () => {
      const response = await apiClient.post('/auth/register', payload);
      const data = response.data.data;
      if (data?.access_token) {
        establishAuthSession({
          accessToken: data.access_token,
          csrfToken: data.csrf_token,
          userId: data.user?.id,
        });
        broadcastAuthRefreshed(data, { established: true });
      }
      return data;
    });
  },

  async login(payload) {
    return coordinateAuthEstablishment(async () => {
      const response = await apiClient.post('/auth/login', payload);
      const data = response.data.data;
      if (data?.access_token) {
        establishAuthSession({
          accessToken: data.access_token,
          csrfToken: data.csrf_token,
          userId: data.user?.id,
        });
        broadcastAuthRefreshed(data, { established: true });
      }
      return data;
    });
  },

  async refresh() {
    return performTokenRefresh();
  },

  async logout() {
    return coordinateLogout(() => apiClient.post('/auth/logout'));
  },

  async logoutAll() {
    // Allow apiClient's 401 interceptor to refresh an expired access token before revoking
    // all server-side sessions so remote devices are reliably signed out.
    await apiClient.post('/auth/logout-all');
  },

  async me() {
    const response = await apiClient.get('/auth/me');
    return response.data.data;
  },
};
