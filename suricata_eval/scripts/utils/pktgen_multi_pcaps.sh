if [[ "$#" -ne 5 ]]; then
    echo "Usage: $0 <pcap_folder> <pktgen_cores> <pktgen_tx_cores> <source_pci_address> <pktgen_script>"
    exit 1
fi

pcap_folder=$1
pktgen_cores=$2
pktgen_tx_cores=$3
source_pci_address=$4
pktgen_script=$5

sleep_time=12
for pcap in $pcap_folder/*.pcap; do
    pcap_name=$(basename "$pcap" .pcap)
    sed -i "s|local file = io.open.*|local file = io.open(output_folder..\"$pcap_name.txt\", \"w\")|" $pktgen_script

    sleep $sleep_time &
    packet_count=$(tshark -r $pcap | wc -l)
    sed -i "s/pktgen.set(port, \"count\", .*/pktgen.set(port, \"count\", $packet_count)/" $pktgen_script
    wait
    echo "Sending $packet_count packets from $pcap..."
    sudo ./builddir/app/pktgen -l $pktgen_cores -n 4 --proc-type primary --a $source_pci_address -- -v -G -T -N -m "[$pktgen_tx_cores].0" -s 0:$pcap -f $pktgen_script > /dev/null 2>&1
    sleep_time=10
done