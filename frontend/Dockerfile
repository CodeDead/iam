# ---- Builder Stage ----
FROM node:26-alpine AS builder

WORKDIR /app

COPY package.json yarn.lock .yarnrc.yml ./
COPY .yarn ./.yarn
RUN --mount=type=cache,target=/root/.yarn/berry/cache \
    node .yarn/releases/yarn-4.19.0.cjs install --immutable

ARG VITE_API_BASE_URL=/api/v1
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}

COPY index.html vite.config.js postcss.config.cjs ./
COPY public ./public
COPY src ./src
COPY security-headers.inc ./security-headers.inc

RUN node -e ' \
  const fs = require("fs"); \
  const raw = (process.env.VITE_API_BASE_URL || "").replace(/^[ \t]+|[ \t]+$/g, ""); \
  let extra = ""; \
  if (raw) { \
    if (/[\x00-\x1f\x7f\s]/.test(raw)) { \
      throw new Error("VITE_API_BASE_URL must not contain whitespace or control characters"); \
    } else if (/^https?:\/\//i.test(raw)) { \
      const parsed = new URL(raw); \
      if (parsed.username || parsed.password) { \
        throw new Error("VITE_API_BASE_URL must not contain embedded credentials"); \
      } \
      const isLoopback = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname.toLowerCase()); \
      if (parsed.protocol === "http:" && !isLoopback) { \
        throw new Error("VITE_API_BASE_URL must use https:// for non-loopback origins"); \
      } \
      extra = " " + parsed.origin; \
    } else if (!raw.startsWith("/") || raw.startsWith("//")) { \
      throw new Error("VITE_API_BASE_URL must be an http(s):// URL or a root-relative path starting with a single /"); \
    } \
  } \
  const tpl = fs.readFileSync("security-headers.inc", "utf8"); \
  const needle = "connect-src '\''self'\'';"; \
  if (!tpl.includes(needle)) { \
    throw new Error("Expected CSP connect-src directive not found in security-headers.inc"); \
  } \
  fs.writeFileSync("security-headers.rendered.inc", tpl.replace(needle, `connect-src '\''self'\''${extra};`)); \
' && node .yarn/releases/yarn-4.19.0.cjs build

# ---- Runtime Stage (Non-Root Unprivileged Nginx) ----
FROM nginxinc/nginx-unprivileged:stable-alpine AS runtime

COPY --from=builder --chown=root:root --chmod=0644 /app/security-headers.rendered.inc /etc/nginx/conf.d/security-headers.inc
COPY --chown=root:root --chmod=0644 nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder --chown=root:root /app/dist /usr/share/nginx/html

USER 101

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

CMD ["nginx", "-g", "daemon off;"]
