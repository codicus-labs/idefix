# The release image. GoReleaser builds it from its prebuilt binaries (one per
# platform under $TARGETPLATFORM/), so it needs no compiler and no emulation;
# see .goreleaser.yaml and docs/releasing.md. Build it locally with
# `mise exec -- goreleaser release --snapshot --clean`.

# Only makes an empty directory, so it runs on the build machine's platform.
FROM --platform=$BUILDPLATFORM busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec AS data
RUN mkdir /data

FROM scratch
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/idefix /idefix
# Writable for a saved signing key (signing_key_file: /data/key.pem); mount a
# volume here to keep it.
COPY --from=data --chown=65534:65534 /data /data
COPY idefix.yaml /etc/idefix/config.yaml
ENV IDEFIX_CONFIG=/etc/idefix/config.yaml
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/idefix"]
