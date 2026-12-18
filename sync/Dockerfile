# Moroz (github.com/groob/moroz), a minimal Santa sync server, built from a pinned commit.
FROM golang:1.23-alpine AS build
RUN apk add --no-cache git && git clone https://github.com/groob/moroz.git /src && cd /src && git checkout e82dacb \
 && CGO_ENABLED=0 go build -o /moroz ./cmd/moroz
FROM alpine:3.20
COPY --from=build /moroz /usr/bin/moroz
EXPOSE 8080
ENTRYPOINT ["moroz"]
