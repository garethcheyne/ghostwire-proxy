# Build stage
FROM node:26-alpine AS builder

WORKDIR /app

ARG BUILD_VERSION=unknown

# pnpm via corepack (Node 25+ no longer bundles it); the version comes from "packageManager" in package.json.
RUN npm install -g corepack@0.36.0 && corepack enable

# Copy package files
COPY package.json pnpm-lock.yaml ./

# Install dependencies
RUN pnpm install --frozen-lockfile

# Copy source files
COPY . .

# Write version file for generateBuildId in next.config.ts
RUN echo "$BUILD_VERSION" > /app/VERSION

# Build the application
RUN pnpm build

# Production stage
FROM node:26-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production

# Install curl for health checks
RUN apk add --no-cache curl

# Create non-root user
RUN addgroup --system --gid 1001 nodejs && \
    adduser --system --uid 1001 nextjs

# Copy built application
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
COPY --from=builder /app/public ./public
# Resolves the client address before Next.js sees the request (see the file)
COPY --from=builder /app/server-wrapper.cjs ./server-wrapper.cjs

# Set ownership
RUN chown -R nextjs:nodejs /app

USER nextjs

EXPOSE 3000

ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

# --trace-warnings: a runtime warning (e.g. MaxListenersExceeded) logs where it came from.
CMD ["node", "--trace-warnings", "server-wrapper.cjs"]
