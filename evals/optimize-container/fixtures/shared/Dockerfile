FROM busybox@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6 AS base
USER 1000:1000
CMD ["awk", "{print $1}", "/preview"]

FROM base AS original
COPY --chmod=644 build-cache /build-cache
ARG SERVICE
COPY --chmod=644 ${SERVICE} /preview

FROM base AS app
ARG SERVICE
COPY --chmod=644 ${SERVICE} /preview

FROM app AS local-dev
COPY --chmod=644 tools /tools

FROM base AS common-dev
COPY --chmod=644 tools /tools
ARG SERVICE
COPY --chmod=644 ${SERVICE} /preview

FROM base AS probe
COPY --chmod=644 probe.sh /probe.sh
ENTRYPOINT ["sh", "/probe.sh"]
