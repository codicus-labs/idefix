# The build stage runs on the build machine's platform and cross-compiles, so
# multi-arch images need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /idefix ./cmd/idefix && mkdir /data

FROM scratch
COPY --from=build /idefix /idefix
# Writable for a saved signing key (signing_key_file: /data/key.pem); mount a
# volume here to keep it.
COPY --from=build --chown=65534:65534 /data /data
COPY idefix.yaml /etc/idefix/config.yaml
ENV IDEFIX_CONFIG=/etc/idefix/config.yaml
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["/idefix"]
