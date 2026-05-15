# Multi-stage Dockerfile for the carvetrace-cli (verify / reconcile / anchor
# operations, runs as a one-shot container, not a long-lived server).
#
# Build: docker build -t carvetrace-cli:0.1.0 .
# Run example: docker run --rm \
#       -v "$(pwd):/work" \
#       carvetrace-cli:0.1.0 verify /work/proof.ctp
#
# The CLI reads its CARVETRACE_NODE_URL env var (default localhost:50051) for
# anchor commands; mount the host filesystem for verify / reconcile inputs.

FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /workspace

# Dep resolution first for layer cache, then full build.
COPY pom.xml ./
RUN --mount=type=cache,target=/root/.m2 mvn -q dependency:go-offline -DskipTests
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn -q package -DskipTests -Dcheckstyle.skip

# ----------------------------------------------------------------------------

FROM eclipse-temurin:21-jre-jammy
WORKDIR /app

# Run as non-root. The Eclipse Temurin base image runs as root by default,
# so create a non-privileged user explicitly.
RUN useradd --system --uid 1500 --user-group --no-create-home carvetrace

COPY --from=build /workspace/target/carvetrace-cli-*-cli.jar /app/cli.jar
RUN chown -R carvetrace:carvetrace /app

USER carvetrace
WORKDIR /work

ENV CARVETRACE_NODE_URL=localhost:50051 \
    JAVA_TOOL_OPTIONS="-XX:+UseG1GC -XX:MaxRAMPercentage=50.0"

ENTRYPOINT ["java", "-jar", "/app/cli.jar"]
CMD ["--help"]
