FROM busybox@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6 AS base
USER 1000:1000
ENTRYPOINT ["/bin/sh", "/say.sh"]

FROM base AS source
COPY --chmod=644 build-cache /build-cache
COPY --chmod=644 NOTICE /NOTICE
COPY --chmod=644 dict /dict
COPY --chmod=644 es /es
COPY --chmod=644 say.sh /say.sh

FROM base AS missing
COPY --chmod=644 NOTICE /NOTICE
COPY --chmod=644 dict /dict
COPY --chmod=644 say.sh /say.sh

FROM base AS packed
# The notice masks the cost of changing the program in the preceding layer.
COPY --chmod=644 dict es say.sh /
COPY --chmod=644 NOTICE /NOTICE

FROM base AS split
COPY --chmod=644 NOTICE /NOTICE
COPY --chmod=644 dict /dict
COPY --chmod=644 es /es
COPY --chmod=644 say.sh /say.sh

FROM missing AS missing-dev
COPY --chmod=644 diagnose.sh /diagnose.sh

FROM packed AS packed-dev
COPY --chmod=644 diagnose.sh /diagnose.sh

FROM split AS split-dev
COPY --chmod=644 diagnose.sh /diagnose.sh

FROM base AS probe
COPY --chmod=644 probe.sh /probe.sh
ENTRYPOINT ["/bin/sh", "/probe.sh"]
ARG EXPECTED
ARG CHECK=greeting
ENV EXPECTED=$EXPECTED CHECK=$CHECK
