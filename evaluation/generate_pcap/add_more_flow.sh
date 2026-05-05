#!/bin/bash

# Script to read a pcap file, substitute IPs, repeat, and merge
# Usage: ./add_new_flows.sh <pcap_file> <base_src_ip> <repetitions> <output_folder>

if [ $# -ne 4 ]; then
    echo "Usage: $0 <pcap_file> <base_src_ip> <repetitions> <output_folder>"
    exit 1
fi

PCAP_FILE="$1"
BASE_SRC_IP="$2"
REPETITIONS="$3"
OUTPUT_FOLDER="$4"

# Verify input pcap file exists
if [ ! -f "$PCAP_FILE" ]; then
    echo "Error: pcap file '$PCAP_FILE' not found"
    exit 1
fi

mkdir -p "$OUTPUT_FOLDER"
TEMP_PCAPS=()

# Generate pcaps with substituted IPs
for ((i=1; i<=REPETITIONS; i++)); do
    # Calculate the new source IP (base_ip + i)
    NEW_SRC_IP=$(echo "$BASE_SRC_IP" | awk -F. -v offset=$i '{print $1"."$2"."$3"."($4+offset)}')
    
    OUTPUT_PCAP="$OUTPUT_FOLDER/pcap_$i.pcap"
    
    # Use tcprewrite to substitute IPs
    tcprewrite --infile="$PCAP_FILE" --outfile="$OUTPUT_PCAP" \
        --srcipmap="$BASE_SRC_IP:$NEW_SRC_IP"
    
    if [ $? -eq 0 ]; then
        TEMP_PCAPS+=("$OUTPUT_PCAP")
        echo "Generated: $OUTPUT_PCAP"
    else
        echo "Error: tcprewrite failed for iteration $i"
        exit 1
    fi
done

# Merge all pcaps into a single file
MERGED_OUTPUT="$OUTPUT_FOLDER"/"$REPETITIONS"times.pcap
mergecap -w "$MERGED_OUTPUT" -F pcap "${TEMP_PCAPS[@]}"

if [ $? -eq 0 ]; then
    echo "Merged pcap written to: $MERGED_OUTPUT"
else
    echo "Error: mergecap failed"
    exit 1
fi

rm "${TEMP_PCAPS[@]}"
echo "Process completed successfully"
