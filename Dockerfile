# Cross-compiles on the build platform, so multi-arch builds do not need emulation.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/logleak ./cmd/logleak

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/logleak /usr/local/bin/logleak
WORKDIR /data
ENTRYPOINT ["logleak"]
CMD ["--help"]
