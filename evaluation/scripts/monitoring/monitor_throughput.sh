#!/bin/bash

if [[ "$#" -ne 1 ]]; then
    echo "Usage: $0 <rx_interface>"
    exit 1
fi

rx_interface=$1
time_interval=1

start_time=$SECONDS

rx_bytes_initial=$(sudo ethtool -S $rx_interface | grep -F ' rx_bytes:' | grep -o '[0-9]\+')
rx_bytes_processed=0

rx_packets_initial=$(sudo ethtool -S $rx_interface | grep -F ' rx_packets:' | grep -o '[0-9]\+')
rx_packets_processed=0

timer_counter=0
while [[ TRUE ]]
do
    if [[ $timer_counter -eq 10 ]]; then
        timer_counter=0
        echo "======================================================================="
    fi
    rx_bytes=$(sudo ethtool -S $rx_interface | grep -F ' rx_bytes:' | grep -o '[0-9]\+')
    rx_packets=$(sudo ethtool -S $rx_interface | grep -F ' rx_packets:' | grep -o '[0-9]\+')

    rx_bytes_interval=$(($rx_bytes - $rx_bytes_initial))
    rx_packets_interval=$(($rx_packets - $rx_packets_initial))

    # Calculate throughput in Gbps (8 bits per byte)
    throughput_gbps=$(echo "scale=2; ($rx_bytes_interval * 8) / (1000000000 * $time_interval)" | bc)

    echo "$rx_bytes_interval bytes, $rx_packets_interval packets, $throughput_gbps Gbps"

    rx_bytes_initial=$rx_bytes
    rx_packets_initial=$rx_packets

    if [[ $rx_bytes_interval -gt 0 ]]; then
        timer_counter=$(($timer_counter + 1))
    fi

    sleep $time_interval
done

echo "Monitoring completed"