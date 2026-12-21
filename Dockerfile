# rednet node for a NAS or a server: the daemon and the `rednet` command,
# with no desktop. Data lives in the /data volume.
#
#   docker build -t rednet .
#   docker run -d --name rednet -v rednet:/data -p 4433:4433/udp rednet
#   docker exec -it rednet rednet status
#
# PUID/PGID choose the user that owns /data (default 1000:1000).
#
# BINARIES=source (default) compiles from this checkout; the release
# workflow uses BINARIES=prebuilt with static binaries in dist/<arch>/.
ARG BINARIES=source

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p rednetd -p rednet-cli \
 && mkdir /out && cp target/release/rednetd target/release/rednet /out/

FROM build AS source-bin

FROM scratch AS prebuilt-bin
ARG TARGETARCH
COPY dist/${TARGETARCH}/rednetd dist/${TARGETARCH}/rednet /out/

FROM ${BINARIES}-bin AS bin

FROM alpine:3
RUN apk add --no-cache su-exec && mkdir /data
COPY --from=bin /out/rednetd /out/rednet /usr/local/bin/
COPY packaging/docker/entrypoint.sh /usr/local/bin/rednet-entrypoint
# The daemon runs as PUID:PGID (default 1000), owner of /data.
ENV REDNET_DIR=/data \
    REDNET_BIND=0.0.0.0:4433 \
    PUID=1000 \
    PGID=1000
VOLUME /data
# Direct connections between nodes (QUIC); relays are used otherwise.
EXPOSE 4433/udp
HEALTHCHECK --interval=1m --timeout=10s CMD ["rednet", "status"]
ENTRYPOINT ["rednet-entrypoint"]
