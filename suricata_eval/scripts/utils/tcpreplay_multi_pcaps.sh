if [[ "$#" -ne 5 ]]; then
    echo "Usage: $0 <pcap_folder> <cores> <interface> <sleep_time> <output_folder>"
    exit 1
fi

pcap_folder=$1
cores=$2
interface=$3
sleep_time=$4
output_folder=$5

output_file="$output_folder/tcpreplay_output.txt"
> $output_file
error_file="$output_folder/tcpreplay_error.txt"
> $error_file

# Separate files into two arrays
pcaps_2015=()
pcaps_other=()

for pcap in $pcap_folder/*.pcap; do
    pcap_name=$(basename "$pcap")
    if [[ $pcap_name == 2015* ]]; then
        pcaps_2015+=("$pcap")
    else
        pcaps_other+=("$pcap")
    fi
done

# Interleave the two arrays
max_idx=${#pcaps_2015[@]}
[[ ${#pcaps_other[@]} -gt $max_idx ]] && max_idx=${#pcaps_other[@]}

for ((i=0; i<max_idx; i++)); do
    for pcap in "${pcaps_2015[$i]}" "${pcaps_other[$i]}"; do
        [[ -z "$pcap" ]] && continue

        sleep $sleep_time
        echo "Sending $pcap..." | tee -a "$output_file"
        sudo numactl -C $cores tcpreplay -q -i $interface -M 750 "$pcap" 2>>"$error_file" 1>> "$output_file"
        sleep_time=2
    done
done