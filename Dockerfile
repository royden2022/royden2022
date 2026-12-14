# RHR SECURITY PLUS — container image for Google Cloud Run (or any Docker host).
# Build:  docker build -t rhr-security-plus .
# Run:    docker run -p 8080:8080 -e RHR_ADMIN_PASSWORD='Change-Me-Str0ng!' rhr-security-plus

# Official Node.js image. If Docker Hub rate-limits you, the same image is mirrored at
# public.ecr.aws/docker/library/node:22-bookworm-slim (pass --build-arg NODE_IMAGE=...).
ARG NODE_IMAGE=node:22-bookworm-slim

FROM ${NODE_IMAGE} AS build
WORKDIR /app
# Build tools are only a fallback for when no prebuilt better-sqlite3 binary is available.
RUN (apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*) \
    || echo "apt-get unavailable: relying on prebuilt better-sqlite3 binaries"
COPY package.json package-lock.json ./
COPY server/package.json server/
COPY client/package.json client/
RUN npm ci
COPY . .
RUN npm run build && npm prune --omit=dev && mkdir -p server/node_modules

FROM ${NODE_IMAGE}
ENV NODE_ENV=production \
    PORT=8080 \
    RHR_DB_FILE=/tmp/rhr/rhr.db \
    RHR_TRUST_PROXY=1
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/server/package.json ./server/
COPY --from=build /app/server/node_modules ./server/node_modules
COPY --from=build /app/server/dist ./server/dist
COPY --from=build /app/client/dist ./client/dist
USER node
WORKDIR /app/server
EXPOSE 8080
CMD ["node", "dist/main.js"]
