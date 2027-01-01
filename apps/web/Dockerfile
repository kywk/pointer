FROM node:24.24.0-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
WORKDIR /src
COPY package*.json ./
RUN npm ci --no-audit --no-fund
COPY index.html demo.html tsconfig.json vite.config.ts vite.locales.ts ./
COPY scripts scripts
COPY src src
COPY public public
ARG VERSION
RUN VITE_VERSION="$VERSION" npm run build && find dist -type f -size +1k \( -name '*.js' -o -name '*.css' -o -name '*.svg' -o -name '*.html' \) -exec gzip -9k {} +

FROM nginx:stable-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
# The base image is rebuilt less often than its packages are repaired.
RUN apk upgrade --no-cache
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /src/dist /usr/share/nginx/html
