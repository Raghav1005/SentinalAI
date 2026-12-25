FROM quay.io/keycloak/keycloak@sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165
FROM eclipse-temurin@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70 AS jre
FROM alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime
COPY --from=jre /opt/java/openjdk/ /opt/java/openjdk/
ENV JAVA_HOME=/opt/java/openjdk HOME=/opt/keycloak PATH=/opt/java/openjdk/bin:$PATH
WORKDIR /opt/keycloak
USER 1000:0

FROM runtime AS optimized
COPY --from=0 --chown=1000:0 /opt/keycloak/ /opt/keycloak/
COPY otel.sha256 /tmp/otel.sha256
COPY jars/opentelemetry-*.jar /tmp/
# Preserve the paths in Quarkus metadata as symlinks to the verified releases.
RUN set -eu; cd /tmp; sha256sum -c otel.sha256; \
    cd /opt/keycloak/lib/lib/main; \
    while read -r digest jar; do \
        old="io.opentelemetry.${jar%1.67.0*}1.62.0${jar#*1.67.0}"; \
        test -f "$old"; cp "/tmp/$jar" "io.opentelemetry.$jar"; \
        ln -sf "io.opentelemetry.$jar" "$old"; \
    done < /tmp/otel.sha256; \
    test -L io.opentelemetry.opentelemetry-api-1.62.0.jar
RUN /opt/keycloak/bin/kc.sh build --health-enabled=true

FROM runtime
COPY --from=optimized /opt/keycloak/ /opt/keycloak/
USER 1000:0
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
