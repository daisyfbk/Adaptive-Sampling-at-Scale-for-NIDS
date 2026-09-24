#!/bin/bash

####
#
# Script for replaying multiple pcap files using tcpreplay with specified rate and merging the output logs
#
####

if [[ "$#" -ne 5 ]]; then
    echo "Usage: $0 <pcap_folder> <interface> <wait_time> <target_seconds> <output_folder>"
    exit 1
fi

pcap_folder=$1
interface=$2
wait_time=$3
target_seconds=$4
output_folder=$5

if ! [[ "$target_seconds" =~ ^[0-9]+([.][0-9]+)?$ ]] || ! awk -v s="$target_seconds" 'BEGIN { exit (s > 0 ? 0 : 1) }'; then
    echo "Error: <target_seconds> must be a positive number"
    exit 1
fi

mkdir -p "$output_folder"

merged_output_file="$output_folder/tcpreplay_output.txt"
merged_error_file="$output_folder/tcpreplay_error.txt"
> "$merged_output_file"
> "$merged_error_file"

shopt -s nullglob
pcaps=("$pcap_folder"/*.pcap)
shopt -u nullglob

if [[ ${#pcaps[@]} -eq 0 ]]; then
    echo "No .pcap files found in: $pcap_folder"
    exit 1
fi

sleep $wait_time

for pcap in "${pcaps[@]}"; do
    pcap_name=$(basename "$pcap")
    pcap_base=${pcap_name%.pcap}

    # Mbps = (bytes * 8) / seconds / 1e6
    pcap_size_bytes=$(stat -c%s "$pcap")
    rate_mbps=$(awk -v b="$pcap_size_bytes" -v s="$target_seconds" 'BEGIN { printf "%.6f", (b * 8.0) / s / 1000000.0 }')

    output_file="$output_folder/${pcap_base}.out.log"
    error_file="$output_folder/${pcap_base}.err.log"

    {
        echo "[$(date '+%F %T')] Sending $pcap"
        echo "[$(date '+%F %T')] Size(bytes): $pcap_size_bytes | Target(seconds): $target_seconds | Rate(Mbps): $rate_mbps"
        sudo tcpreplay -q -i "$interface" --mbps="$rate_mbps" "$pcap"
        rc=$?
        echo "[$(date '+%F %T')] Finished $pcap with exit code $rc"
        exit "$rc"
    } >"$output_file" 2>"$error_file" &
done

wait

for pcap in "${pcaps[@]}"; do
    pcap_name=$(basename "$pcap")
    pcap_base=${pcap_name%.pcap}

    output_file="$output_folder/${pcap_base}.out.log"
    error_file="$output_folder/${pcap_base}.err.log"

    {
        echo "===== $pcap_base ====="
        cat "$output_file"
        echo
    } >> "$merged_output_file"

    {
        echo "===== $pcap_base ====="
        cat "$error_file"
        echo
    } >> "$merged_error_file"

    rm "$output_file" "$error_file"
done

echo "Per-pcap logs written to: $output_folder"
echo "Merged output log: $merged_output_file"
echo "Merged error log:  $merged_error_file"