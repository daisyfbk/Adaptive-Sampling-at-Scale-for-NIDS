#!/bin/bash

# Move a network interface to or from a network namespace
# Usage: move_link_to_netns.sh <interface> <netns> <ip/cidr> <direction>
# direction: 0 = move out, 1 = move in

if [ $# -ne 4 ]; then
    echo "Usage: $0 <interface> <netns> <ip/cidr> <direction (0=out, 1=in)>"
    exit 1
fi

interface=$1
netns=$2
ip_cidr=$3
direction=$4

if [ "$direction" -eq 1 ]; then
    # Move interface into netns
    sudo ip link set "$interface" netns "$netns"
    sudo ip netns exec "$netns" ip link set "$interface" up
    sudo ip netns exec "$netns" ip link set "$interface" promisc on
    sudo ip netns exec "$netns" ip addr add "$ip_cidr" dev "$interface"
elif [ "$direction" -eq 0 ]; then
    # Move interface out of netns
    sudo ip netns exec "$netns" ip link set "$interface" netns 1
else
    echo "Invalid direction. Use 0 (out) or 1 (in)"
    exit 1
fi