ARG PROVIDER_SOURCE=compiled
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS node
FROM --platform=$BUILDPLATFORM maven:3.9-eclipse-temurin-21 AS compiled
WORKDIR /workspace
COPY --from=node /usr/local/ /usr/local/
COPY pom.xml LICENSE ./
COPY spi/pom.xml spi/
COPY theme/pom.xml theme/
COPY spi/src spi/src
RUN --mount=type=cache,target=/root/.m2 mvn -pl spi -am -B -ntp package -DskipTests \
    && cp spi/target/keycloak-cn-spi.jar /
WORKDIR /workspace/theme
COPY theme/package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY theme/ ./
RUN --mount=type=cache,target=/root/.m2 KEYCLOAKIFY_USE_DEFAULT_MAVEN_REPO=true npm run build-keycloak-theme \
    && cp dist_keycloak/keycloak-cn-theme.jar /

FROM ${PROVIDER_SOURCE} AS providers

FROM quay.io/keycloak/keycloak:26.8.2 AS optimized
ENV LIQUIBASE_ANALYTICS_ENABLED=false
COPY --from=providers --chown=keycloak:keycloak /keycloak-cn-spi.jar /keycloak-cn-theme.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build --db=postgres --health-enabled=true

FROM quay.io/keycloak/keycloak:26.8.2
ENV LIQUIBASE_ANALYTICS_ENABLED=false
COPY --from=optimized /opt/keycloak/ /opt/keycloak/
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
CMD ["start", "--optimized"]
