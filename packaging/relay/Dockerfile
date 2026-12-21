# The registry's own relay: iroh's relay server, same version as rednet's
# transport. It only forwards encrypted traffic between the registry's
# nodes when they cannot connect directly; it sees no content.
#
#   docker build -t rednet-relay packaging/relay
#   (see compose.yaml for the settings)
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
RUN cargo install iroh-relay@1.7.0 --locked --features server --root /out

FROM alpine:3
COPY --from=build /out/bin/iroh-relay /usr/local/bin/iroh-relay
COPY entrypoint.sh /usr/local/bin/rednet-relay
# Let's Encrypt certificates are kept here.
VOLUME /certs
# HTTP (certificate challenge), HTTPS (relaying), QUIC (address discovery).
EXPOSE 80/tcp 443/tcp 7842/udp
ENTRYPOINT ["rednet-relay"]
