if [[ "$#" -ne 4 ]]; then
    echo "Usage: $0 <pcap_folder> <cores>  <interface> <output_folder>"
    exit 1
fi

pcap_folder=$1
cores=$2
interface=$3
output_folder=$4

sleep_time=20
for pcap in $pcap_folder/*.pcap; do
    pcap_name=$(basename "$pcap" .pcap)

    sleep $sleep_time
    echo "Sending $pcap..."
    sudo numactl -C $cores tcpreplay -q -i $interface -M 500 $pcap > $output_folder/$pcap_name.txt
    sleep_time=10
done