FROM golang:1.27-alpine3.23 AS build

ARG GO_BUILD_ENTRYPOINT="cmd/api/main.go"
ARG GO_BUILD_FLAGS=""
ARG APP_NAME="infra-lens"
ARG TZ=America/Belem

ENV APP_NAME=${APP_NAME} \
    TZ=${TZ}

WORKDIR /build

# Install build dependencies
RUN apk update && \
    apk add --no-cache gcc musl-dev tzdata

COPY . .

# Build the Go application with CGO enabled
RUN CGO_ENABLED=1 go build ${GO_BUILD_FLAGS} -o ${APP_NAME} ${GO_BUILD_ENTRYPOINT}

FROM alpine:3.23 AS runtime

ARG APP_NAME="infra-lens"
ARG APP_USER_ID=1001
ARG APP_GROUP_ID=1001
ARG TZ=America/Belem

ENV APP_NAME=${APP_NAME} \
    TZ=${TZ} \
    APP_HOME=/${APP_NAME} \
    LOG_DIR=/var/log/${APP_NAME}

# Install runtime dependencies
RUN apk update && \
    apk add --no-cache ca-certificates tzdata curl wget bash

# Set timezone
RUN ln -snf /usr/share/zoneinfo/${TZ} /etc/localtime && \
    echo ${TZ} > /etc/timezone

# Create non-root user and group
RUN addgroup -g ${APP_GROUP_ID} ${APP_NAME} && \
    adduser -D -u ${APP_USER_ID} -G ${APP_NAME} -s /bin/sh ${APP_NAME} && \
    mkdir -p ${APP_HOME} ${LOG_DIR} && \
    chown -R ${APP_NAME}:${APP_NAME} ${APP_HOME} ${LOG_DIR}

# Copy the compiled binary from build stage
COPY --from=build --chown=${APP_NAME}:${APP_NAME} /build/${APP_NAME} /usr/local/bin/${APP_NAME}

# SQL migrations, applied by the API at startup (databases.local.migrations_path)
COPY --from=build --chown=${APP_NAME}:${APP_NAME} /build/migrations ${APP_HOME}/migrations

# Copy healthcheck script if exists
COPY --chown=${APP_NAME}:${APP_NAME} ./scripts/sh/healthcheck.sh /usr/local/bin/

# Make binaries executable
RUN chmod +x /usr/local/bin/healthcheck.sh
RUN chmod +x /usr/local/bin/${APP_NAME}

# Use non-root user
USER ${APP_NAME}

WORKDIR ${APP_HOME}

# Define volumes for data and logs (Optional)
# VOLUME ["${APP_HOME}", "${LOG_DIR}"]

# Healthcheck configuration
HEALTHCHECK --interval=60s --timeout=10s --start-period=5s --retries=3 \
    CMD /usr/local/bin/healthcheck.sh

# Entrypoint and default command
ENTRYPOINT ["/bin/sh", "-c", "/usr/local/bin/${APP_NAME} -config ${APP_HOME}/config.yml"]
