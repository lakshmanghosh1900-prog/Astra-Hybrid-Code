FROM node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9 AS dependencies
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund --fetch-retries=3 --fetch-timeout=120000

FROM node:24.22.2-bookworm-slim@sha256:01d566e8d94d8c619591d78652babfccd3c6992a3dffa9ed5ab39e11cf6c70e9 AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    ASTRA_NEXT_TMPFS=1
COPY --from=dependencies /app/node_modules ./node_modules
COPY . .
RUN mkdir .next && chown node:node .next
USER node
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=5s --start-period=180s CMD node -e "fetch('http://127.0.0.1:3000/').then(response => process.exit(response.ok ? 0 : 1))"
CMD ["node", "scripts/runtime-start.mjs"]
