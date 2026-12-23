FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go schema.sql login.html ./
RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/mcp-auth-sidecar .

FROM scratch
LABEL org.opencontainers.image.source="https://github.com/orangeboyChen/mcp-auth-sidecar"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/mcp-auth-sidecar /mcp-auth-sidecar
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/mcp-auth-sidecar"]
