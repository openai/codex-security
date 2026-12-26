FROM busybox@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6 AS base
USER 1000:1000
ENTRYPOINT ["sh", "/program"]
ARG PROGRAM=program
ARG DICTIONARY=dictionary

FROM base AS program-last
COPY --chmod=644 ${DICTIONARY} /dictionary
COPY --chmod=644 ${PROGRAM} /program
WORKDIR /work

FROM base AS dictionary-last
COPY --chmod=644 ${PROGRAM} /program
COPY --chmod=644 ${DICTIONARY} /dictionary
WORKDIR /work

FROM program-last AS source
COPY --chmod=644 build-cache /build-cache

FROM base AS probe
COPY --chmod=644 probe.sh /probe.sh
ARG EXPECTED
ENV EXPECTED=$EXPECTED CHECK=greeting
ENTRYPOINT ["sh", "/probe.sh"]
