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
  const fromSearch =
    typeof fromLocation === 'object' &&
    typeof fromLocation?.search === 'string' &&
    fromLocation.search.startsWith('?')
      ? fromLocation.search
      : '';
  const rawInput =
    typeof fromLocation === 'string'
      ? fromLocation
      : typeof fromLocation?.pathname === 'string'
        ? `${fromLocation.pathname}${fromSearch}`
        : null;

  if (
    typeof rawInput !== 'string' ||
    !rawInput.startsWith('/') ||
    rawInput.startsWith('//') ||
    rawInput.includes('\\') ||
    CONTROL_CHAR_REGEX.test(rawInput)
  ) {
    return '/';
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(rawInput, 'https://app.invalid');
  } catch {
    return '/';
  }

  if (
    parsedUrl.origin !== 'https://app.invalid' ||
    !parsedUrl.pathname.startsWith('/') ||
    parsedUrl.pathname.startsWith('//')
  ) {
    return '/';
  }

  const canonicalPath = parsedUrl.pathname;
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(canonicalPath);
  } catch {
    return '/';
  }

  if (
    !decodedPath.startsWith('/') ||
    decodedPath.startsWith('//') ||
    decodedPath.includes('\\') ||
    CONTROL_CHAR_REGEX.test(decodedPath)
  ) {
    return '/';
  }

  const normalizedPath = decodedPath.replace(/\/+$/, '').toLowerCase() || '/';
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
  const granted = Array.isArray(permissions) ? permissions : [];
  if (required && !granted.includes(required)) {
    return '/';
  }

  const safeSearch =
    parsedUrl.search.startsWith('?') &&
    !parsedUrl.search.includes('\\') &&
    !CONTROL_CHAR_REGEX.test(parsedUrl.search)
      ? parsedUrl.search
      : '';
  return `${canonicalPath}${safeSearch}`;
}
