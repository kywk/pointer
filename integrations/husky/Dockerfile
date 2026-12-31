FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS cli
COPY pointer.py /app/pointer.py
WORKDIR /work
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-B", "/app/pointer.py"]

FROM cli AS generator
USER root
RUN apk add --no-cache nodejs npm go openjdk21-jdk
COPY tool/package*.json /opt/tool/
RUN npm ci --prefix /opt/tool --ignore-scripts --no-audit --no-fund \
    && npm cache clean --force
ENV PATH="/opt/tool/node_modules/.bin:${PATH}"
USER 65534:65534
