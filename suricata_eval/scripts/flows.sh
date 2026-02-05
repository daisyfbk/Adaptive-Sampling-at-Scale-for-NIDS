### "Outside" side settings where no suricata runs"
source_interface="ens1f0np0"

### "Suricata" side settings where suricata runs
suricata_namespace="dpu2"
suricata_interface="ens3f0np0"

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <trex_folder> <output_folder>"
    exit 1
fi

trex_folder=$1
output_folder=$2 # Relative or absolute?

# Experiment settings
loops=5
proto="udp" # "tcp"
time_to_monitor=80
time_to_run=60
rates=(25 50 75 100)
flows=(10 100 1000)

# Cores setup
suricata_management_core="7-10"
suricata_threads=(8 16 32)

# Config indicator
change_start_str="af-packet"
change_end_str="cluster-id"

for config in ./../etc/config/*.yaml; do
    if [[ $config != *"af_packet"* ]]; then
        continue
    fi
    for ruleset in ./../etc/rulesets/*.rules; do
        if [[ $ruleset != *"emerging"* ]]; then
            continue
        fi
        printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '#'
        echo "Starting performance experiment --- Ruleset: $ruleset; config: $config;"
        printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
        for threads in "${suricata_threads[@]}"; do
            suricata_thread_range="11-$(($threads + 10))"
            suricata_cores_range="7-$(($threads + 10))"

            sudo ip netns exec $suricata_namespace ip link set $suricata_interface down
            sudo ip netns exec $suricata_namespace ethtool -L $suricata_interface combined $threads
            sudo ip netns exec $suricata_namespace ethtool -K $suricata_interface rxhash on
            sudo ip netns exec $suricata_namespace ethtool -K $suricata_interface ntuple on
            sudo ip netns exec $suricata_namespace ip link set $suricata_interface up
            sudo ip netns exec $suricata_namespace ethtool -X eth1 hkey 6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A:6D:5A equal 16
            sudo ip netns exec $suricata_namespace ethtool -A $suricata_interface rx off
            sudo ip netns exec $suricata_namespace ethtool -C $suricata_interface adaptive-rx off adaptive-tx off rx-usecs 125
            sudo ip netns exec $suricata_namespace ethtool -G $suricata_interface rx 8192
            sudo ip netns exec $suricata_namespace ethtool -X $suricata_interface hfunc toeplitz
            sudo ip netns exec $suricata_namespace set_irq_affinity_cpulist.sh $suricata_cores_range $suricata_interface
            sudo ip netns exec $suricata_namespace ip link set dev $suricata_interface xdp off

            if [[ $config == *"dpdk"* ]]; then
                change_start_str="dpdk"
                change_end_str="interrupt-mode"
            fi
            sed -i "/$change_start_str:/,/$change_start_str/ s/threads: .*/threads: $threads /" $config
            sed -i "/worker-cpu-set:/,/mode/ s/cpu: .*/cpu: [ $suricata_thread_range ]/" $config
            for rate in "${rates[@]}"; do
                for flow in "${flows[@]}"; do
                    for i in $(seq 1 $loops); do
                        config_base=$(basename "$config" .yaml)
                        config_name="${config_base#*_}"
                        output_folder_final="$output_folder"/"$threads""_cores"/"$rate""_rate"/$flow"_flows"/"$config_name"/"$(basename $ruleset .rules)"/"loop_$i/"

                        source_folder=$(pwd)
                        if [[ "$0" != /* ]]; then
                            output_folder_final="$source_folder"/"$output_folder_final"
                        fi
                        mkdir -p "$output_folder_final"

                        if [[ $config_base == *"af_xdp"* ]]; then
                            sudo ip netns exec $suricata_namespace ip link set dev $suricata_interface xdp off
                            sudo ip netns exec $suricata_namespace numactl -C $suricata_cores_range suricata -vvvv -c $config -S "$(pwd)/"$ruleset --af-xdp=$suricata_interface -l "$output_folder_final" -D
                        elif [[ $config_base == *"af_packet"* ]]; then
                            sudo ip netns exec $suricata_namespace numactl -C $suricata_cores_range suricata -vvvv -c $config -S "$(pwd)/"$ruleset --af-packet=$suricata_interface -l "$output_folder_final" -D
                        elif [[ $config_base == *"dpdk"* ]]; then
                            sudo ip netns exec $suricata_namespace numactl -C $suricata_cores_range suricata -vvvv -c $config -S "$(pwd)/"$ruleset --dpdk -l "$output_folder_final" -D
                        else
                            sudo ip netns exec $suricata_namespace numactl -C $suricata_cores_range suricata -vvvv -c $config -S "$(pwd)/"$ruleset --pcap=$suricata_interface -l "$output_folder_final" -D
                        fi
                        sleep 5

                        printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
                        echo "Started mpstat"
                        mpstat -o JSON -P $suricata_cores_range 1 $time_to_monitor > "$output_folder_final"/cpu_usage.log 2>&1 &

                        echo "Setting up RX and TX monitors"
                        bash monitoring/if_monitor_rx_netns.sh $suricata_namespace $suricata_interface $source_interface $time_to_monitor "$output_folder_final" &
                        monitor_pid=$!

                        printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
                        echo "Sending traffic with TRex..." 
                        cd $trex_folder
                        sudo ./t-rex-64 -i --prefix trex > "$output_folder_final"/trex_server.log 2>&1 &
                        trex_pid=$!

                        sleep 5
                        cd $source_folder
                        python ../etc/trex/flows.py -d $time_to_run -f $flow -r "$rate""%" --protocol $proto -l "$output_folder_final"/trex.log

                        echo "Finished sending traffic"

                        echo "Waiting for monitor to finish..."
                        wait $monitor_pid

                        if [[ -f /usr/local/var/run/suricata.pid ]]; then
                            sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
                            sudo rm /usr/local/var/run/suricata.pid
                        fi
                        sudo kill -INT $trex_pid
                        sudo rm -rf /dev/hugepages/rtemap_*
                        sudo rm -rf /dev/hugepages/trexmap_*
                        sleep 3

                        printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' - 
                    done
                done
            done
        done
    done
done



            