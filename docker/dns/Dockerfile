FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iproute2 \
        libnetfilter-queue-dev \
        dnsmasq \
    && rm -rf /var/lib/apt/lists/*
