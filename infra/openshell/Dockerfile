# A coding agent and the Govern Agents hook, to run inside OpenShell (README.md beside this file). Build the `agent`
# target for work; `measure` adds the toolchains our measurements use.

# Debian's `make` resets its user before each command, and OpenShell refuses that call, so every rule fails with
# "Operation not permitted". Built without `posix_spawn` it works.
FROM debian:bookworm-slim AS make
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make curl ca-certificates \
  && curl -fsSL https://ftp.gnu.org/gnu/make/make-4.4.1.tar.gz -o /make.tgz \
  && echo "dd16fb1d67bfab79a72f5e8390735c49e3e8e70b4945a15ab1f81ddb78658fb3  /make.tgz" | sha256sum -c \
  && tar -xzf /make.tgz && cd /make-4.4.1 && ./configure --disable-posix-spawn > /dev/null && make -s > /dev/null

FROM node:22-bookworm-slim AS agent
ARG CLAUDE_CODE_VERSION=2.1.353
ARG GOVERNAGENTS_VERSION=0.5.5
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git openssh-client procps python3 python3-venv \
  && rm -rf /var/lib/apt/lists/* \
  && npm install -g --no-fund --no-audit "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" "governagents@${GOVERNAGENTS_VERSION}" \
  && npm cache clean --force
COPY --from=make /make-4.4.1/make /usr/local/bin/make
# OpenShell runs the image's own user, never root, and gives it /sandbox as its home and workspace.
RUN groupadd -g 10001 sandbox && useradd -u 10001 -g sandbox -d /sandbox -s /bin/bash sandbox && mkdir -p /sandbox && chown sandbox:sandbox /sandbox
WORKDIR /sandbox
USER sandbox

FROM golang:1.24-bookworm AS go
FROM oven/bun:1.4.2-debian AS bun
FROM agent AS measure
USER root
COPY --from=go /usr/local/go /usr/local/go
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
RUN npm install -g --no-fund --no-audit pnpm@10 && ln -s /usr/local/go/bin/go /usr/local/bin/go
USER sandbox
