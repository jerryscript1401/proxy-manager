# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM node:24-bookworm AS tools
RUN npm install --global pnpm@11.0.9

FROM tools AS backend
ADD https://github.com/sub-store-org/Sub-Store.git#7a7fcb38eb5f936e88c19fbb05a72d05e76491ab /src
COPY patches/backend.patch /tmp/backend.patch
WORKDIR /src
RUN git apply /tmp/backend.patch
WORKDIR /src/backend
RUN pnpm install --frozen-lockfile && pnpm bundle:esbuild

FROM tools AS frontend
ADD https://github.com/sub-store-org/Sub-Store-Front-End.git#fdea554e75813a3b7884b5916b2f8c4d933d04d8 /src
COPY patches/frontend.patch /tmp/frontend.patch
WORKDIR /src
RUN git apply /tmp/frontend.patch
COPY ui/ProfileEditor.vue /src/src/views/ProfileEditor.vue
RUN pnpm install --frozen-lockfile && pnpm build

FROM tools AS dependencies
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

FROM node:24-bookworm-slim
LABEL org.opencontainers.image.source="https://github.com/jerryscript1401/proxy-manager"
LABEL org.opencontainers.image.title="Proxy Manager"
WORKDIR /app
COPY --from=dependencies /app/node_modules ./node_modules
COPY --from=backend /src/backend/dist/sub-store.bundle.js ./build/engine.cjs
COPY --from=frontend /src/dist ./build/frontend
COPY --from=backend /src/LICENSE ./licenses/Sub-Store
COPY --from=frontend /src/LICENSE ./licenses/Sub-Store-Front-End
COPY LICENSE README.md package*.json ./
COPY server ./server
USER node
EXPOSE 8080
CMD ["node", "server/main.cjs"]
