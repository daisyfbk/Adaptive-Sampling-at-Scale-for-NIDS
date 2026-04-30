#!/bin/bash

set -u

usage() {
    echo "Usage:"
    echo "  $0 <interface> <rx_or_tx> <time_to_run> <output_folder>"
    exit 1
}

read_stat() {
    local iface="$1"
    local key="$2"
    sudo ethtool -S "$iface" | grep -m1 -F " $key:" | awk '{print $2}'
}

if [[ $# -ne 4 ]]; then
    usage
fi

interface="$1"
rx_or_tx="$2"
time_to_run="$3"
output_folder="$4"

if ! [[ "$time_to_run" =~ ^[0-9]+$ ]] || [[ "$time_to_run" -le 0 ]]; then
    echo "Error: <time_to_run> must be a positive integer."
    exit 1
fi

time_interval=1
mkdir -p "$output_folder"

out_file="$output_folder/throughput.log"

: > "$out_file"
echo "$interface" >> "$out_file"
echo "bytes, packets processed" >> "$out_file"

bytes_initial=$(read_stat "$interface" "${rx_or_tx}_bytes")
packets_initial=$(read_stat "$interface" "${rx_or_tx}_packets")

bytes_processed=0
packets_processed=0

reports_with_data=0

sleep "$time_interval"
end=$((SECONDS + time_to_run - 1))

while [[ $SECONDS -lt $end ]]; do
    bytes_current=$(read_stat "$interface" "${rx_or_tx}_bytes")
    packets_current=$(read_stat "$interface" "${rx_or_tx}_packets")

    bytes_interval=$((bytes_current - bytes_initial))
    packets_interval=$((packets_current - packets_initial))

    # Guard against counter resets/wraps
    [[ $bytes_interval -lt 0 ]] && bytes_interval=0
    [[ $packets_interval -lt 0 ]] && packets_interval=0

    bytes_processed=$((bytes_processed + bytes_interval))
    packets_processed=$((packets_processed + packets_interval))

    echo "$bytes_interval,$packets_processed" >> "$out_file"

    if [[ $bytes_interval -gt 0 ]]; then
        reports_with_data=$((reports_with_data + 1))
    fi

    bytes_initial=$bytes_current
    packets_initial=$packets_current

    sleep "$time_interval"
done

echo "$bytes_processed bytes processed" >> "$out_file"
echo "$packets_processed packets processed" >> "$out_file"
if [[ $reports_with_data -gt 0 ]]; then
    avg_mbps=$(echo "scale=2; (($bytes_processed*8 / $reports_with_data) / $time_interval) / 1024 / 1024" | bc)
    echo "$avg_mbps Mbps" >> "$out_file"
fi

echo "Single-interface monitoring completed"