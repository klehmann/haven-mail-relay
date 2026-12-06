# Haven Mail Relay as a Node server (Fly.io, Docker, any VM). See README › Deploy on Fly.io.
FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY tsconfig*.json ./
COPY src ./src
RUN npm run bundle:node

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production PORT=8080
# One self-contained file (the relay and the ws package); no node_modules at runtime.
COPY --from=build /app/dist/node-server.cjs ./node-server.cjs
USER node
EXPOSE 8080
CMD ["node", "node-server.cjs"]
