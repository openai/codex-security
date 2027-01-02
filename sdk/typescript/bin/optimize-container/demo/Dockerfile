FROM busybox@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6 AS base

FROM base AS build
# Synthetic build-only data makes size differences reproducible.
RUN dd if=/dev/zero of=/build-cache bs=1024 count=4096
COPY --chmod=644 serve.sh /serve.sh

FROM build AS original
# Existing orders belong to root and the service group.
RUN mkdir /data && chown 0:1000 /data && chmod 775 /data
USER 0:1000
VOLUME /data
CMD ["sh", "/serve.sh", "/data"]

FROM base AS probe
COPY --chmod=644 probe.sh /probe.sh
USER 1000:1000
ENTRYPOINT ["sh", "/probe.sh"]

FROM base AS service
COPY --from=build /serve.sh /serve.sh
CMD ["sh", "/serve.sh", "/data"]

FROM service AS rewrite
# A different group can read the original orders but cannot change them.
RUN mkdir /data && chown 1001:1001 /data && chmod 700 /data
VOLUME /data
USER 1001:1001

FROM service AS runtime
RUN mkdir /data && chown 1000:1000 /data && chmod 700 /data
VOLUME /data
USER 1000:1000

FROM runtime AS broken
CMD ["sh", "/serve.sh", "/tmp"]

FROM runtime AS larger
COPY --from=build /build-cache /unused

FROM runtime AS dev
COPY --chmod=644 probe.sh /probe.sh

FROM runtime AS app
