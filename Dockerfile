# Multi-stage Dockerfile for carvetrace-cli (v0.4+).
#
# Produces a container image that runs any carvetrace subcommand. The
# launcher script ($DIR/carvetrace) is the v0.4 launcher-stub + shaded
# uber-jar hybrid ; the un-shaded OpenTimestamps LGPL-3 dependency rides
# adjacent in $DIR/lib/ per the licensing terms (see /carvetrace/LICENSING.md).
#
# ---------------------------------------------------------------------------
# Build (canonical, CI-style — requires GitHub Packages credentials because
# carvetrace-cli depends on SNAPSHOT artifacts published to ghcr.io maven repo) :
#
#   echo -n "$GITHUB_TOKEN" > /tmp/github_token
#   docker buildx build \
#     --secret id=github_token,src=/tmp/github_token \
#     --build-arg GITHUB_ACTOR="$GITHUB_ACTOR" \
#     -t ghcr.io/aryamind-tech/carvetrace:0.4.0 \
#     .
#
# Where $GITHUB_TOKEN has scope `read:packages` on aryamind-tech/* and
# $GITHUB_ACTOR is the GitHub username the token was issued under.
#
# Customer-side use of the resulting image needs NO credentials — customers
# pull from ghcr.io/aryamind-tech/carvetrace:VERSION.
# ---------------------------------------------------------------------------
#
# Two intended runtime uses :
#
# 1. One-shot commands (default) :
#      docker run --rm \
#        -v "$PWD:/work" \
#        ghcr.io/aryamind-tech/carvetrace:0.4.0 \
#        verify-bundle /work/bundle.zip --public-key /work/producer.pem
#
# 2. Long-running operator-UI mode :
#      docker run --rm -p 8090:8090 \
#        -v "$PWD/chain:/var/lib/carvetrace/chain" \
#        -v "$PWD/keys:/etc/carvetrace/keys:ro" \
#        ghcr.io/aryamind-tech/carvetrace:0.4.0 \
#        serve \
#          --carve-data /var/lib/carvetrace/chain \
#          --port 8090 \
#          --producer-id my-producer \
#          --public-key /etc/carvetrace/keys/producer-key.pem \
#          --signing-key /etc/carvetrace/keys/producer-key.pem
#
# For a Kubernetes-native deployment (StatefulSet + PVC), use the Helm chart
# at `charts/carvetrace`. It wraps usage #2 with the right shape for k8s.

# syntax=docker/dockerfile:1.6

# ============================================================================
# Stage 1 — build
# ============================================================================
FROM maven:3.9-eclipse-temurin-21 AS build

# GITHUB_ACTOR : the GitHub username the credentials were issued under.
# GITHUB_TOKEN_READ comes via Docker build-secret, NOT as a build arg, to
# avoid leaking it into the image history.
ARG GITHUB_ACTOR=
ENV GITHUB_ACTOR=${GITHUB_ACTOR}

WORKDIR /workspace

# Bring in the local Maven settings + the parent multi-module structure so the
# build resolves the carvetrace-protocol / carvetrace-verify / carvetrace-sdk-*
# siblings that this jar depends on.
COPY settings.xml /root/.m2/settings.xml
COPY pom.xml ./
COPY src ./src
COPY carvetrace-checkstyle.xml ./

# Dep resolution first for layer caching, then package + assemble launcher.
# GITHUB_TOKEN_READ is mounted as a Docker secret (best practice : never lands
# in any image layer or history). Maven settings.xml references it via
# ${env.GITHUB_TOKEN_READ}, so we read the secret into the environment for
# the duration of each RUN command.
RUN --mount=type=cache,target=/root/.m2 \
    --mount=type=secret,id=github_token,target=/run/secrets/github_token \
    export GITHUB_TOKEN_READ="$(cat /run/secrets/github_token)" \
 && mvn -q dependency:go-offline -DskipTests

RUN --mount=type=cache,target=/root/.m2 \
    --mount=type=secret,id=github_token,target=/run/secrets/github_token \
    export GITHUB_TOKEN_READ="$(cat /run/secrets/github_token)" \
 && mvn -q package -DskipTests -Dcheckstyle.skip

# ============================================================================
# Stage 2 — runtime
# ============================================================================
FROM eclipse-temurin:21-jre-jammy

LABEL org.opencontainers.image.title="CarveTrace CLI" \
      org.opencontainers.image.description="EU AI Act evidence platform — CLI + operator UI server" \
      org.opencontainers.image.vendor="Aryamind SARL" \
      org.opencontainers.image.source="https://github.com/aryamind-tech/carvetrace-cli" \
      org.opencontainers.image.licenses="LicenseRef-Aryamind-Commercial AND LicenseRef-LGPL-3.0-only" \
      org.opencontainers.image.url="https://carvetrace.com"

# Run as non-root. Eclipse Temurin runs as root by default ; create a dedicated
# unprivileged user with a fixed UID/GID so the runtime maps cleanly into
# Kubernetes PodSecurityPolicy / PSA-baseline scenarios.
RUN groupadd --system --gid 1500 carvetrace \
 && useradd  --system --uid 1500 --gid 1500 --no-create-home --shell /usr/sbin/nologin carvetrace

# Pre-create the conventional chain + keys + config directories owned by the
# carvetrace user. Customers can either mount over them or write to them
# in-place.
RUN mkdir -p /app /var/lib/carvetrace/chain /etc/carvetrace/keys /etc/carvetrace/conf \
 && chown -R carvetrace:carvetrace /app /var/lib/carvetrace /etc/carvetrace

WORKDIR /app

# Copy the v0.4 launcher (shaded uber-jar with stub shebang) + the un-shaded
# LGPL-3 OpenTimestamps lib adjacent to it. The launcher's shebang reads
# $DIR/lib/* on the classpath when present.
COPY --from=build --chown=carvetrace:carvetrace /workspace/target/carvetrace /app/carvetrace
COPY --from=build --chown=carvetrace:carvetrace /workspace/target/lib       /app/lib

RUN chmod +x /app/carvetrace

USER carvetrace

ENV JAVA_TOOL_OPTIONS="-XX:+UseG1GC -XX:MaxRAMPercentage=70.0 -XX:+ExitOnOutOfMemoryError" \
    CARVETRACE_CHAIN_DIR=/var/lib/carvetrace/chain \
    CARVETRACE_KEYS_DIR=/etc/carvetrace/keys

# Default port for `carvetrace serve` ; declared so kubelet probes work without
# extra config. The launcher does not expose ports when running one-shot
# commands.
EXPOSE 8090

# The launcher script is the entrypoint ; the user picks any carvetrace
# subcommand as the CMD. Default is --help so an interactive `docker run`
# prints the command surface.
ENTRYPOINT ["/app/carvetrace"]
CMD ["--help"]

# ============================================================================
# Health check : for `serve` mode, the readiness endpoint is /api/v1/auth/me ;
# for one-shot commands, no health check applies. The Dockerfile-level
# HEALTHCHECK targets serve-mode and is harmless when the container is
# invoked one-shot (a failed health check during a 5-second one-shot doesn't
# affect the run).
# ============================================================================
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD curl --silent --fail --max-time 3 \
    http://localhost:8090/api/v1/auth/me \
    || exit 1
