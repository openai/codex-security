ARG PREFIX=base
FROM busybox@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6 AS base
USER 1000:1000
CMD ["awk", "{print $1}", "/preview"]

FROM base AS cached
COPY --chmod=644 build-cache /build-cache

FROM cached AS original
ARG SERVICE
COPY --chmod=644 ${SERVICE} /preview

FROM base AS app
ARG SERVICE
COPY --chmod=644 ${SERVICE} /preview

FROM app AS local-dev
COPY --chmod=644 tools /tools

FROM base AS tools
COPY --chmod=644 tools /tools

FROM tools AS common-dev
ARG SERVICE
COPY --chmod=644 ${SERVICE} /preview

# For the update experiment, use cached for the source, base for apps
# and tools for both dev images. Only the preview program changes.
FROM ${PREFIX} AS workload
CMD ["sh", "/preview"]

FROM workload AS bundled
COPY --chmod=644 dependency preview /

FROM workload AS dependency
COPY --chmod=644 dependency /dependency

FROM dependency AS split
COPY --chmod=644 preview /preview

FROM dependency AS equipped
COPY --chmod=644 tools /tools
COPY --chmod=644 preview /preview

FROM base AS probe
COPY --chmod=644 probe.sh /probe.sh
ARG SUFFIX=""
ENV SUFFIX=$SUFFIX
ENTRYPOINT ["sh", "/probe.sh"]
