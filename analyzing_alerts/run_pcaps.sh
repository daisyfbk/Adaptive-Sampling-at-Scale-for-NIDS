#!/bin/bash

# Check if both arguments are provided
if [ $# -ne 2 ]; then
    echo "Usage: $0 <pcap_folder> <output_folder>"
    exit 1
fi

pcap_folder="$1"
output_folder="$2"

# Create output folder if it doesn't exist
mkdir -p "$output_folder"

if [[ -f /usr/local/var/run/suricata.pid ]]; then
    sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
    sudo rm /usr/local/var/run/suricata.pid
fi

script_path=$(dirname $(realpath -s "$0"))
output_path=$(realpath -s $output_folder)
for pcap_file in "$pcap_folder"/*.pcap*; do
    if [ -f "$pcap_file" ]; then
        filename=$(basename "$pcap_file")
        echo "Processing $filename..."
        if [[ $filename == *.pcap ]]; then
            output_subfolder="$output_path/${filename%.pcap}"
        elif [[ $filename == *.pcapng ]]; then
            output_subfolder="$output_path/${filename%.pcapng}"
        else
            echo "Unsupported file format: $filename. Skipping."
            continue
        fi
        final_folder="$(realpath -s $output_subfolder)"
        mkdir -p "$final_folder"

        dataset=$(basename $pcap_folder)
        if [[ $dataset == *"CIC"* ]]; then
            sudo suricata -vv -c $script_path/config/suricata_$dataset.yaml -S $script_path/rulesets/emerging-all.rules -l $final_folder -r $pcap_file
        else
            sudo suricata -vv -c $script_path/config/suricata.yaml -S $script_path/../etc/rulesets/emerging-all.rules -l $final_folder -r $pcap_file
        fi
        sleep 5
    fi
done

echo "All pcap files processed. Results saved to $output_folder"