### "Outside" side settings where no suricata runs"
source_interface="ens1f0np0"

### "Suricata" side settings where suricata runs
suricata_namespace="dpu2"
suricata_interface="ens3f0np0"

suricata_cores_range="7-15"
suricata_management_core="7"
suricata_thread_cores=8
suricata_thread_range="8-15"

pktgen_cores="5-6"
pktgen_tx_core="6"


if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <pktgen_folder> <output_folder>"
    exit 1
fi

pktgen_folder=$1
output_folder=$2 # Relative or absolute?

# Configure interface for CPU and RSS affinity
sudo ip netns exec $suricata_namespace ethtool -L $suricata_interface combined $suricata_cores
sudo ip netns exec $suricata_namespace ethtool -K $suricata_interface rxhash on
sudo ip netns exec $suricata_namespace set_irq_affinity_cpulist.sh $suricata_thread_range $suricata_interface
sudo ip netns exec $suricata_namespace ip link set dev $suricata_interface xdp off

# Experiment settings
loops=1
rates=(10) # rate (1 20 50 100)
protos=("udp") #("udp" "tcp")

time_to_monitor=80
time_to_run=60

sed -i "s|time_to_run = .*|time_to_run = $time_to_run|g" ../etc/pktgen/config.lua

for config in ./../etc/config/*.yaml; do
    if [[ $config != *"dpdk"* ]]; then
        continue
    fi

    for ruleset in ./../etc/rulesets/*.rules; do
        printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '#'
        echo "Starting performance experiment --- Ruleset: $ruleset; config: $config;"
        printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
        for rate in "${rates[@]}"; do
            echo "Updating Pktgen Lua config file"
            sed -i "s|rate = .*|rate = $rate|g" ../etc/pktgen/config.lua
            for proto in "${protos[@]}"; do
                sed -i "s|proto = .*|proto = \"$proto\"|g" ../etc/pktgen/config.lua

                for i in $(seq 1 $loops); do
                    config_base=$(basename "$config" .yaml)
                    config_name="${config_base#*_}"
                    output_folder_final="$output_folder"/"$proto"/"$rate"/"$config_name"/"$(basename $ruleset .rules)"/"loop_$i/"

                    source_folder=$(pwd)
                    if [[ "$0" != /* ]]
                    then
                        output_folder_final="$source_folder"/"$output_folder_final"
                    fi
                    mkdir -p "$output_folder_final"
                    sed -i "s|output_folder = .*|output_folder = \"$output_folder_final\"|g" ../etc/pktgen/config.lua

                    if [[ $config_base == *"af_xdp"* ]]; then
                        sudo ip netns exec $suricata_namespace ip link set dev $suricata_interface xdp off
                        sudo ip netns exec $suricata_namespace numactl -C $suricata_cores_range suricata -v -c $config -S "$(pwd)/"$ruleset --af-xdp=$suricata_interface -l "$output_folder_final" -D
                    elif [[ $config_base == *"af_packet"* ]]; then
                        sudo ip netns exec $suricata_namespace numactl -C $suricata_cores_range suricata -v -c $config -S "$(pwd)/"$ruleset --af-packet=$suricata_interface -l "$output_folder_final" -D
                    elif [[ $config_base == *"dpdk"* ]]; then
                        sudo ip netns exec $suricata_namespace numactl -C $suricata_cores_range suricata -v -c $config -S "$(pwd)/"$ruleset --dpdk -l "$output_folder_final" -D
                    else
                        sudo ip netns exec $suricata_namespace numactl -C $suricata_cores_range suricata -v -c $config -S "$(pwd)/"$ruleset --pcap=$suricata_interface -l "$output_folder_final" -D
                    fi
                    suricata_pid=$!
                    sleep 10

                    echo "Setting up RX and TX monitors"
                    printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
                    bash monitoring/if_monitor.sh $suricata_namespace $suricata_interface $suricata_namespace $suricata_interface $time_to_monitor "$output_folder_final" &
                    sleep 3          

                    sudo ip netns exec $suricata_namespace ethtool -S $suricata_interface > "$output_folder_final"/ethtool_before.txt          

                    echo "Sending traffic with Pktgen..." 
                    lua_config_folder="$source_folder/../etc/pktgen/"
                    cd $pktgen_folder
                    sudo ./usr/local/bin/pktgen -l $pktgen_cores -n 4 --proc-type auto --a 0000:01:00.0 --file-prefix=pktgen -- -P -T -N -m "[$pktgen_tx_core].0" -f "$lua_config_folder"/config.lua
                    echo "Finished sending traffic"
                    cd $source_folder

                    sudo ip netns exec $suricata_namespace ethtool -S $suricata_interface > "$output_folder_final"/ethtool_after.txt          

                    echo "Waiting for monitor to finish..."
                    wait $monitor_pid
                    if [[ -f /usr/local/var/run/suricata.pid ]]; then
                        sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
                        sudo rm /usr/local/var/run/suricata.pid
                    fi
                    sleep 5
                    # sudo kill -9 $(ps aux | grep suricata | grep -v grep | awk '{print $2}')

                    printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' - 
                done
            done
        done
        exit
    done
done



            