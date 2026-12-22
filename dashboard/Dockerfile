FROM node:24-alpine AS base
WORKDIR /app
COPY package.json package-lock.json ./
# "ci" installs exactly what the lock file lists. No package may run its own scripts.
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY . .

# Used only by "docker compose run --rm dashboard-tests".
FROM base AS test
# The test program saves a small temporary file here.
RUN chown node:node /app
USER node
CMD ["npm", "test"]

FROM base AS build
RUN npm run build

# Only the finished files go into the last image. Node.js is not needed to serve them.
# This nginx image runs without root rights.
FROM nginxinc/nginx-unprivileged:1.30-alpine-slim AS dashboard
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
