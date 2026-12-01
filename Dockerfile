ARG PROVIDER_SOURCE=compiled
FROM --platform=$BUILDPLATFORM maven:3.9-eclipse-temurin-21 AS compiled
WORKDIR /workspace
COPY pom.xml LICENSE ./
COPY spi/pom.xml spi/
COPY theme/pom.xml theme/
RUN --mount=type=cache,target=/root/.m2 mvn -B -ntp dependency:go-offline
COPY spi/src spi/src
COPY theme/src theme/src
RUN --mount=type=cache,target=/root/.m2 mvn -B -ntp package -DskipTests \
    && cp spi/target/keycloak-cn-spi.jar theme/target/keycloak-cn-theme.jar /

FROM ${PROVIDER_SOURCE} AS providers

FROM quay.io/keycloak/keycloak:26.8.2 AS optimized
ENV LIQUIBASE_ANALYTICS_ENABLED=false
COPY --from=providers --chown=keycloak:keycloak /keycloak-cn-spi.jar /keycloak-cn-theme.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build --db=postgres

FROM quay.io/keycloak/keycloak:26.8.2
ENV LIQUIBASE_ANALYTICS_ENABLED=false
COPY --from=optimized /opt/keycloak/ /opt/keycloak/
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
CMD ["start", "--optimized"]
