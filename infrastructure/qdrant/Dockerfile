FROM alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS unpack
ADD --checksum=sha256:3d31e85e54cf6e461680dafdbe7d45ac6e16635ba6e7fa721e1b65c707d03e69 https://github.com/qdrant/qdrant/releases/download/v1.21.0/qdrant-x86_64-unknown-linux-musl.tar.gz /tmp/server.tgz
RUN tar xzf /tmp/server.tgz -C /tmp qdrant && chmod 0555 /tmp/qdrant

FROM alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
WORKDIR /qdrant
COPY --from=unpack /tmp/qdrant /qdrant/qdrant
USER 1000:1000
RUN /qdrant/qdrant --version | grep -F '1.21.0'
ENTRYPOINT ["/qdrant/qdrant", "--disable-telemetry"]
