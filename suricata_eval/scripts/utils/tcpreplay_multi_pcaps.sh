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

for pcap in $pcap_folder/*.pcap; do
    pcap_name=$(basename "$pcap" .pcap)

    sleep $sleep_time
    echo "Sending $pcap..."
    sudo numactl -C $cores tcpreplay -q -i $interface -M 1000 $pcap 2>>"$error_file" 1>> "$output_file"
    sleep_time=5
done