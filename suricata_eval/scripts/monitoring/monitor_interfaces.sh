#!/bin/bash

set -u

usage() {
    echo "Usage:"
    echo "  $0 <rx_interface> <tx_interface> <time_to_run> <output_folder>"
    echo "  $0 <rx_namespace> <rx_interface> <tx_interface> <time_to_run> <output_folder>"
    echo "  $0 <rx_interface> <tx_namespace> <tx_interface> <time_to_run> <output_folder>"
    echo "  $0 <rx_namespace> <rx_interface> <tx_namespace> <tx_interface> <time_to_run> <output_folder>"
    exit 1
}

netns_exists() {
    ip netns list 2>/dev/null | awk '{print $1}' | grep -Fxq "$1"
}

read_stat() {
    local ns="$1"
    local iface="$2"
    local key="$3"

    if [[ -n "$ns" ]]; then
        sudo ip netns exec "$ns" ethtool -S "$iface" | grep -m1 -F " $key:" | awk '{print $2}'
    else
        sudo ethtool -S "$iface" | grep -m1 -F " $key:" | awk '{print $2}'
    fi
}

if [[ $# -ne 4 && $# -ne 5 && $# -ne 6 ]]; then
    usage
fi

rx_namespace=""
tx_namespace=""

case $# in
    4)
        rx_interface="$1"
        tx_interface="$2"
        time_to_run="$3"
        output_folder="$4"
        ;;
    5)
        # Disambiguation:
        # - if $1 is a netns => rx is in netns
        # - if $2 is a netns => tx is in netns
        if netns_exists "$1" && ! netns_exists "$2"; then
            rx_namespace="$1"
            rx_interface="$2"
            tx_interface="$3"
            time_to_run="$4"
            output_folder="$5"
        elif netns_exists "$2" && ! netns_exists "$1"; then
            rx_interface="$1"
            tx_namespace="$2"
            tx_interface="$3"
            time_to_run="$4"
            output_folder="$5"
        else
            echo "Error: for 5 arguments, either arg1 or arg2 must be a valid network namespace (but not both)."
            usage
        fi
        ;;
    6)
        rx_namespace="$1"
        rx_interface="$2"
        tx_namespace="$3"
        tx_interface="$4"
        time_to_run="$5"
        output_folder="$6"
        ;;
esac

if ! [[ "$time_to_run" =~ ^[0-9]+$ ]] || [[ "$time_to_run" -le 0 ]]; then
    echo "Error: <time_to_run> must be a positive integer."
    exit 1
fi

time_interval=1
mkdir -p "$output_folder"

rx_out_file="$output_folder/rx_throughput.log"
tx_out_file="$output_folder/tx_throughput.log"

: > "$rx_out_file"
echo "$rx_interface" >> "$rx_out_file"
echo "bytes, packets processed" >> "$rx_out_file"

: > "$tx_out_file"
echo "$tx_interface" >> "$tx_out_file"
echo "bytes, packets processed" >> "$tx_out_file"

rx_bytes_initial=$(read_stat "$rx_namespace" "$rx_interface" "rx_bytes")
tx_bytes_initial=$(read_stat "$tx_namespace" "$tx_interface" "tx_bytes")
rx_packets_initial=$(read_stat "$rx_namespace" "$rx_interface" "rx_packets")
tx_packets_initial=$(read_stat "$tx_namespace" "$tx_interface" "tx_packets")

rx_bytes_processed=0
tx_bytes_processed=0
rx_packets_processed=0
tx_packets_processed=0

rx_reports_with_data=0
tx_reports_with_data=0

sleep "$time_interval"
end=$((SECONDS + time_to_run - 1))

while [[ $SECONDS -lt $end ]]; do
    rx_bytes=$(read_stat "$rx_namespace" "$rx_interface" "rx_bytes")
    tx_bytes=$(read_stat "$tx_namespace" "$tx_interface" "tx_bytes")
    rx_packets=$(read_stat "$rx_namespace" "$rx_interface" "rx_packets")
    tx_packets=$(read_stat "$tx_namespace" "$tx_interface" "tx_packets")

    rx_bytes_interval=$((rx_bytes - rx_bytes_initial))
    tx_bytes_interval=$((tx_bytes - tx_bytes_initial))
    rx_packets_interval=$((rx_packets - rx_packets_initial))
    tx_packets_interval=$((tx_packets - tx_packets_initial))

    # Guard against counter resets/wraps
    [[ $rx_bytes_interval -lt 0 ]] && rx_bytes_interval=0
    [[ $tx_bytes_interval -lt 0 ]] && tx_bytes_interval=0
    [[ $rx_packets_interval -lt 0 ]] && rx_packets_interval=0
    [[ $tx_packets_interval -lt 0 ]] && tx_packets_interval=0

    rx_bytes_processed=$((rx_bytes_processed + rx_bytes_interval))
    tx_bytes_processed=$((tx_bytes_processed + tx_bytes_interval))
    rx_packets_processed=$((rx_packets_processed + rx_packets_interval))
    tx_packets_processed=$((tx_packets_processed + tx_packets_interval))

    echo "$rx_bytes_interval,$rx_packets_processed" >> "$rx_out_file"
    echo "$tx_bytes_interval,$tx_packets_processed" >> "$tx_out_file"

    if [[ $rx_bytes_interval -gt 0 ]]; then
        rx_reports_with_data=$((rx_reports_with_data + 1))
    fi
    if [[ $tx_bytes_interval -gt 0 ]]; then
        tx_reports_with_data=$((tx_reports_with_data + 1))
    fi

    rx_bytes_initial=$rx_bytes
    tx_bytes_initial=$tx_bytes
    rx_packets_initial=$rx_packets
    tx_packets_initial=$tx_packets

    sleep "$time_interval"
done

echo "$rx_bytes_processed bytes processed" >> "$rx_out_file"
echo "$rx_packets_processed packets processed" >> "$rx_out_file"
if [[ $rx_reports_with_data -gt 0 ]]; then
    avg_mbps=$(echo "scale=2; (($rx_bytes_processed*8 / $rx_reports_with_data) / $time_interval) / 1024 / 1024" | bc)
    echo "$avg_mbps Mbps" >> "$rx_out_file"
fi

echo "$tx_bytes_processed bytes processed" >> "$tx_out_file"
echo "$tx_packets_processed packets processed" >> "$tx_out_file"
if [[ $tx_reports_with_data -gt 0 ]]; then
    avg_mbps=$(echo "scale=2; (($tx_bytes_processed*8 / $tx_reports_with_data) / $time_interval) / 1024 / 1024" | bc)
    echo "$avg_mbps Mbps" >> "$tx_out_file"
fi

echo "RX and TX monitoring completed"