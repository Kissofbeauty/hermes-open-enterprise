# Daily log collection + backups. No network, no Docker socket.
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache bash coreutils findutils jq tar gzip age tzdata

COPY scripts/ /ops/
COPY crontab /etc/crontabs/root
RUN chmod 0755 /ops/*.sh && chmod 0600 /etc/crontabs/root

# busybox crond in the foreground; job output goes to the container log
CMD ["crond", "-f", "-l", "8", "-d", "8"]
