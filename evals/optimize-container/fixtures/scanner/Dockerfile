ARG SCANNER=scratch

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS probe
COPY --chmod=0444 probe.mjs /probe.mjs
USER 10001:10001
ENTRYPOINT ["node", "--disable-warning=ExperimentalWarning", "/probe.mjs"]

# Copy the exact installed scanner. A second npm install can change the payload.
FROM ${SCANNER} AS installed
FROM scratch AS compact
COPY --from=installed / /
ENV NODE_VERSION=26.15.0 \
    CODEX_SECURITY_STATE_DIR=/output/.codex-security-state \
    GIT_TERMINAL_PROMPT=0 \
    HOME=/state CODEX_HOME=/state
WORKDIR /state
ENTRYPOINT ["/usr/local/bin/codex-security-entrypoint"]
CMD ["--help"]
USER 10001:10001
