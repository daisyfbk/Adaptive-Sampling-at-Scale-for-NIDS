if [[ $# -ne 3 ]]; then
    echo "Usage: $0 <sending_interface> <suricata_interface> <output_folder_final>"
    exit 1
fi

source_folder="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"

sending_interface="$1"
suricata_interface="$2"
output_folder_final="$3"

suricata_cores="10"
suricata_cores_range="10-19"

config="/home/hbeckerbrum/NIDS_project/suricata_eval/etc/config/suricata_af_packet.yaml"
ruleset="/home/hbeckerbrum/NIDS_project/suricata_eval/etc/rulesets/emerging-all.rules"

sed -i "/af-packet:/,/cluster-id/ s/threads: .*/threads: $suricata_cores /" $config
sed -i "/worker-cpu-set:/,/mode/ s/cpu: .*/cpu: [ $suricata_cores_range ]/" $config

pcap="/home/hbeckerbrum/installed_from_source/Pktgen-DPDK/pcap/2013-12-17_capture1_ctu_7.pcap"

sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S $ruleset --af-packet=$suricata_interface -l $source_folder/"$output_folder_final" -D
sleep 5


cargo build 
sudo ./target/debug/proposal -i $suricata_interface -s "$source_folder/$output_folder_final" -c $suricata_cores_range > "$output_folder_final"/sampling.log 2>&1 &
sampler=$!
sleep 2
sudo tcpreplay -i $sending_interface --mbps=300 $pcap


sleep 20
if [[ -f /usr/local/var/run/suricata.pid ]]; then
    echo "Stopping Suricata..."
    sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
    sudo rm /usr/local/var/run/suricata.pid
fi

sudo kill -INT $sampler
