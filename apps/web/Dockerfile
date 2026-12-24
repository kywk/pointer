FROM node:24.21.0-alpine AS build
WORKDIR /src
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY src src
ARG VERSION
RUN VITE_VERSION="$VERSION" npm run build

FROM nginx:stable-alpine
# The base image is rebuilt less often than its packages are repaired.
RUN apk upgrade --no-cache
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /src/dist /usr/share/nginx/html
