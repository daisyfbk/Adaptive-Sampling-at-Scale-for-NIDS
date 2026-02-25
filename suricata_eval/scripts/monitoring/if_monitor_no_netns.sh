#!/bin/bash

if [[ "$#" -ne 4 ]]; then
    echo "Usage: $0 <rx_interface> <tx_interface> <time_to_run> <output_folder>"
    exit 1
fi

rx_interface=$1
tx_interface=$2
time_to_run=$3
output_folder="$4"

time_interval=1

rx_out_file="$output_folder"/"rx_throughput.log"
if [[ ! -f "$rx_out_file" ]]; then
    touch "$rx_out_file"
fi
> "$rx_out_file"
echo $rx_interface >> $rx_out_file
echo "bytes, packets processed" >> $rx_out_file

tx_out_file="$output_folder"/"tx_throughput.log"
if [[ ! -f "$tx_out_file" ]]; then
    touch "$tx_out_file"
fi
> "$tx_out_file"
echo $tx_interface >> $tx_out_file
echo "bytes, packets processed" >> $tx_out_file


start_time=$SECONDS

rx_bytes_initial=$(sudo ethtool -S $rx_interface | grep -F ' rx_bytes:' | grep -o '[0-9]\+')
tx_bytes_initial=$(sudo ethtool -S $tx_interface | grep -F ' tx_bytes:' | grep -o '[0-9]\+')
rx_bytes_processed=0
tx_bytes_processed=0


rx_packets_initial=$(sudo ethtool -S $rx_interface | grep -F ' rx_packets:' | grep -o '[0-9]\+')
tx_packets_initial=$(sudo ethtool -S $tx_interface | grep -F ' tx_packets:' | grep -o '[0-9]\+')
rx_packets_processed=0
tx_packets_processed=0

rx_reports_with_data=0
tx_reports_with_data=0

# ethtool -S $tx_interface > "$output_folder"/"$tx_interface"_initial_stats.log
# ethtool -S $rx_interface > "$output_folder"/"$rx_interface"_initial_stats.log

sleep $time_interval
end=$((SECONDS+time_to_run-1))
while [[ $SECONDS -lt $end ]]
do
    rx_bytes=$(sudo ethtool -S $rx_interface | grep -F ' rx_bytes:' | grep -o '[0-9]\+')
    tx_bytes=$(sudo ethtool -S $tx_interface | grep -F ' tx_bytes:' | grep -o '[0-9]\+')

    rx_packets=$(sudo ethtool -S $rx_interface | grep -F ' rx_packets:' | grep -o '[0-9]\+')
    tx_packets=$(sudo ethtool -S $tx_interface | grep -F ' tx_packets:' | grep -o '[0-9]\+')

    rx_bytes_interval=$(($rx_bytes - $rx_bytes_initial))
    rx_bytes_processed=$(($rx_bytes_processed + $rx_bytes_interval))
    rx_packets_processed=$(($rx_packets_processed + $rx_packets - $rx_packets_initial))
    echo "$rx_bytes_interval,$rx_packets_processed" >> $rx_out_file
    if [[ $rx_bytes_interval -gt 0 ]]; then
        rx_reports_with_data=$((rx_reports_with_data + 1))
    fi

    rx_bytes_initial=$rx_bytes
    rx_packets_initial=$rx_packets

    tx_bytes_interval=$(($tx_bytes - $tx_bytes_initial))
    tx_bytes_processed=$(($tx_bytes_processed + $tx_bytes_interval))
    tx_packets_processed=$(($tx_packets_processed + $tx_packets - $tx_packets_initial))
    echo "$tx_bytes_interval,$tx_packets_processed" >> $tx_out_file
    if [[ $tx_bytes_interval -gt 0 ]]; then
        tx_reports_with_data=$((tx_reports_with_data + 1))
    fi

    tx_bytes_initial=$tx_bytes
    tx_packets_initial=$tx_packets
    sleep $time_interval
done  

# ethtool -S $tx_interface > "$output_folder"/"$tx_interface"_final_stats.log
# ethtool -S $rx_interface > "$output_folder"/"$rx_interface"_final_stats.log

end_time=$SECONDS
echo "$rx_bytes_processed bytes processed" >> $rx_out_file
echo "$rx_packets_processed packets processed" >> $rx_out_file
if [[ $rx_reports_with_data -gt 0 ]]; then
    avg_mbps=$(echo "scale=2; (($rx_bytes_processed*8 / $rx_reports_with_data) / $time_interval) / 1024 / 1024" | bc)
    echo "$avg_mbps Mbps" >> $rx_out_file
fi


echo "$tx_bytes_processed bytes processed" >> $tx_out_file
echo "$tx_packets_processed packets processed" >> $tx_out_file
if [[ $tx_reports_with_data -gt 0 ]]; then
    avg_mbps=$(echo "scale=2; (($tx_bytes_processed*8 / $tx_reports_with_data) / $time_interval) / 1024 / 1024" | bc)
    echo "$avg_mbps Mbps" >> $tx_out_file
fi


echo "RX and TX monitoring completed"