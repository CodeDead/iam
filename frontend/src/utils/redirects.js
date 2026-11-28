const ROUTE_PERMISSIONS = {
  '/users': 'users.read',
  '/roles': 'roles.read',
  '/permissions': 'permissions.read',
  '/audit-logs': 'audit_logs.read',
  '/profile': 'profile.read',
};

const BLOCKED_REDIRECT_PATHS = ['/login', '/register', '/forbidden', '/unauthorized'];
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

export function resolvePostLoginRedirect(fromLocation, permissions = []) {
  const fromPath = typeof fromLocation === 'string' ? fromLocation : fromLocation?.pathname;
  const fromSearch =
    typeof fromLocation === 'object' && typeof fromLocation?.search === 'string'
      ? fromLocation.search
      : '';

  if (
    typeof fromPath !== 'string' ||
    !fromPath.startsWith('/') ||
    fromPath.startsWith('//') ||
    fromPath.includes('\\') ||
    CONTROL_CHAR_REGEX.test(fromPath)
  ) {
    return '/';
  }

  const normalizedPath = fromPath.replace(/\/+$/, '').toLowerCase() || '/';
  if (
    BLOCKED_REDIRECT_PATHS.some(
      (blocked) => normalizedPath === blocked || normalizedPath.startsWith(`${blocked}/`)
    )
  ) {
    return '/';
  }

  const required = Object.entries(ROUTE_PERMISSIONS).find(
    ([prefix]) => normalizedPath === prefix || normalizedPath.startsWith(`${prefix}/`)
  )?.[1];
  if (required && !permissions.includes(required)) {
    return '/';
  }

  const safeSearch =
    fromSearch.startsWith('?') && !fromSearch.includes('\\') && !CONTROL_CHAR_REGEX.test(fromSearch)
      ? fromSearch
      : '';
  return `${fromPath}${safeSearch}`;
}
