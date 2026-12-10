FROM busybox@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6 AS base

FROM base AS build
# Synthetic build-only data makes size differences reproducible.
RUN dd if=/dev/zero of=/build-cache bs=1024 count=4096
COPY --chmod=644 serve.sh /serve.sh

FROM build AS original
USER 0
VOLUME /data
CMD ["sh", "/serve.sh", "/data"]

FROM base AS probe
COPY --chmod=644 probe.sh /probe.sh
USER 1000:1000
ENTRYPOINT ["sh", "/probe.sh"]

FROM base AS runtime
COPY --from=build /serve.sh /serve.sh
RUN mkdir /data && chown 1000:1000 /data && chmod 700 /data
VOLUME /data
USER 1000:1000
CMD ["sh", "/serve.sh", "/data"]

FROM runtime AS broken
CMD ["sh", "/serve.sh", "/tmp"]

FROM runtime AS rewrite
# Writes to existing orders work only on volumes created by this image.
CMD ["sh", "-ec", "if [ -f /data/order ]; then touch /data/order; fi; exec sh /serve.sh /data"]

FROM runtime AS larger
COPY --from=build /build-cache /unused

FROM runtime AS dev
CMD ["/bin/sh"]

FROM runtime AS app
