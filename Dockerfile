# syntax=docker/dockerfile:1
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agent-preflight ./cmd/agent-preflight

FROM scratch
WORKDIR /github/workspace
COPY --from=build /out/agent-preflight /usr/local/bin/agent-preflight
ENTRYPOINT ["/usr/local/bin/agent-preflight"]
