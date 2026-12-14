#!/bin/sh
set -e

# LAN mirroring for the Docker lab when Docker runs under Docker Desktop
# (WSL2, Windows, or macOS). Use plain ./mirror.sh instead on a native Linux
# host where the Docker daemon runs in the same kernel as your shell.
#
# Why this is different: with Docker Desktop the containers live inside the
# Docker Desktop VM, not in your WSL distro. The host-side veths and the Docker
# bridge are in that VM's network namespace, so `ip link` / `tc` run from your
# shell can't see them. This script instead runs tc from a privileged helper
# container attached to the VM's host netns (--network host), where the veths
# are visible. It reuses the already-built router image, so nothing is pulled.
#
# Run it from the repo directory, after `docker compose up`, as a normal user
# (it does not need sudo; the helper container is privileged). Rerun it after
# any `docker compose up` that recreates containers, since veth names change.
# To mirror more clients, add them to CLIENTS below.
#
# Check it works: ping client2 from client1 while running
# `tcpdump -i <LAN iface> icmp` inside the router. The pings should show up.

CLIENTS="client1 client2"

# Read a value from inside a container, stripped of whitespace / CR.
cval() {
    docker compose exec -T "$1" sh -c "$2" | tr -d '[:space:]'
}

# The router interface that holds the LAN address.
LAN_IFACE=$(docker compose exec -T router ip -o -4 addr show \
    | awk '/10\.0\.1\.254/ {print $2; exit}')
if [ -z "$LAN_IFACE" ]; then
    echo "could not find the router's LAN interface (10.0.1.254). Is the lab up?" >&2
    exit 1
fi

ROUTER_MAC=$(cval router "cat /sys/class/net/$LAN_IFACE/address")
ROUTER_IFLINK=$(cval router "cat /sys/class/net/$LAN_IFACE/iflink")

# Collect "name:iflink" for each client. iflink is the ifindex of the peer
# veth over in the Docker Desktop VM's root netns, which the helper resolves.
# The pipe in cval hides exec failures from set -e, so check for empty here.
CLIENT_SPECS=""
for c in $CLIENTS; do
    idx=$(cval "$c" "cat /sys/class/net/eth0/iflink")
    if [ -z "$idx" ]; then
        echo "could not read eth0 of $c. Is it running?" >&2
        exit 1
    fi
    CLIENT_SPECS="$CLIENT_SPECS $c:$idx"
done

# Reuse the router's image (has iproute2 / tc) by its ID, so we don't depend on
# the compose project name or pull anything from a registry.
HELPER_IMG=$(docker inspect -f '{{.Image}}' router)

# Everything below runs inside the Docker Desktop VM's host network namespace.
docker run --rm -i \
    --network host \
    --privileged \
    -e ROUTER_MAC="$ROUTER_MAC" \
    -e ROUTER_IFLINK="$ROUTER_IFLINK" \
    -e CLIENT_SPECS="$CLIENT_SPECS" \
    "$HELPER_IMG" sh -s <<'EOF'
set -e

# Resolve a root-netns ifindex to its interface name, without needing awk.
resolve() {
    for d in /sys/class/net/*; do
        [ -r "$d/ifindex" ] || continue
        if [ "$(cat "$d/ifindex")" = "$1" ]; then
            basename "$d"
            return 0
        fi
    done
    return 1
}

ROUTER_VETH=$(resolve "$ROUTER_IFLINK") || {
    echo "router veth (iflink $ROUTER_IFLINK) not found in the VM host netns" >&2
    exit 1
}

for spec in $CLIENT_SPECS; do
    name=${spec%%:*}
    idx=${spec##*:}
    v=$(resolve "$idx") || {
        echo "  $name: veth (iflink $idx) not found, skipping" >&2
        continue
    }
    tc qdisc del dev "$v" clsact 2>/dev/null || true
    tc qdisc add dev "$v" clsact
    tc filter add dev "$v" ingress prio 1 flower dst_mac "$ROUTER_MAC" action ok
    tc filter add dev "$v" ingress prio 2 flower dst_mac ff:ff:ff:ff:ff:ff action ok
    tc filter add dev "$v" ingress prio 3 matchall action mirred egress mirror dev "$ROUTER_VETH"
    echo "mirroring $name ($v) -> router ($ROUTER_VETH)"
done
EOF
