if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <output_folder>"
    exit 1
fi

source_folder="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
output_folder=$1 # Relative or absolute?

### "Outside" side settings where no suricata runs"
tx_interface="ens1f0np0"
tx_pci_address="0000:01:00.0"

### "Suricata" side settings where suricata runs
suricata_namespace="dpu2"
suricata_interface="ens3f0np0"

trex_folder="/opt/trex/v3.08/"
pcaps_folder="/home/hbeckerbrum/NIDS_project/pcaps/"
ebpf_sampling_folder="/home/hbeckerbrum/NIDS_project/sampling/"
proposal_folder="/home/hbeckerbrum/NIDS_project/proposal/"

config=$source_folder/../etc/config/suricata_af_packet.yaml
ruleset=$source_folder/../etc/rulesets/emerging-all.rules

# Cores setup

tcpreplay_cores="1-4"
trex_cores="1-8"

rx_nic_cores="9-47"
rx_nic_cores_num=39

xdp_core="9-10"

suricata_management_core="9-10"
suricata_threads=(8) #(8 16 32)

bash ./utils/setup.sh $suricata_interface $rx_nic_cores_num $rx_nic_cores

# Experiment settings
loops=1
time_to_monitor=80
time_to_run=60
rate=60
stategies=("no_sampling" "proposal" "flow_sample" "packet_sample") # Keep this order

# Sampling configurations (packets window_size)
flow_sample_configs=("100 1" "50 2.5" "25 5")
packet_sample_configs=("1000 0.01" "500 0.01" "100 0.01")

# Small Elephants
elephant_flows=(1000)
mice_flows_values=(50000) #(50000)

# Big elephants
# elephant_flows=(10)
# mice_flows_values=(500 5000 50000)

printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '#'
echo "Starting performance experiment --- Ruleset: $ruleset; config: $config;\n"
for threads in "${suricata_threads[@]}"; do
    suricata_thread_range="11-$(($threads + 10))"
    suricata_cores_range="9-$(($threads + 10))"

    sed -i "/af-packet:/,/cluster-id/ s/threads: .*/threads: $threads /" $config
    sed -i "/worker-cpu-set:/,/mode/ s/cpu: .*/cpu: [ $suricata_thread_range ]/" $config
    
    for sampling_mode in "${stategies[@]}"; do
        if [[ $sampling_mode != "proposal" ]]; then
            continue
        fi

        # Determine which configurations to use based on sampling mode
        if [[ $sampling_mode == *"flow_sample"* ]]; then
            sampling_configs=("${flow_sample_configs[@]}")
            sampling_config_file=$ebpf_sampling_folder/etc/flow_sample.json
        elif [[ $sampling_mode == *"packet_sample"* ]]; then
            sampling_configs=("${packet_sample_configs[@]}")
            sampling_config_file=$ebpf_sampling_folder/etc/packet_sample.json
        elif [[ $sampling_mode == *"proposal"* ]]; then
            sampling_configs=("probabilistic" "probabilistic_cm")
        else
            # For no_sampling and proposal, use a single dummy config
            sampling_configs=("dummy")
            unset sampling_config_file
        fi

        echo "Running sampling mode: $sampling_mode with Suricata threads: $threads"
        for sample_config in "${sampling_configs[@]}"; do
            echo "Sample config: $sample_config"
            # Update the sampling config in the JSON configuration file (only for sampling modes)
            if [[ $sampling_mode == *"flow_sample"* || $sampling_mode == *"packet_sample"* ]]; then
                read -r packets window_size <<< "$sample_config"
                echo "Updating sampling config: packets=$packets, window_size=$window_size"

                sed -i "s/\"packets\":.*/\"packets\": $packets,/" $sampling_config_file
                sed -i "s/\"window_size\":.*/\"window_size\": $window_size/" $sampling_config_file
            fi

            for mice_flows in "${mice_flows_values[@]}"; do
                for i in $(seq 1 $loops); do
                    config_base=$(basename "$config" .yaml)
                    config_name="${config_base#*_}"

                    output_folder_final="$output_folder"/"$mice_flows"_mice/"$threads""_cores"/$sampling_mode/"loop_$i/"
                    if [[ $sampling_mode == *"flow_sample"* ]]; then
                        output_folder_final="$output_folder"/"$mice_flows"_mice/"$threads""_cores"/"flow_sample_${packets}_${window_size}"/"loop_$i/"
                    elif [[ $sampling_mode == *"packet_sample"* ]]; then
                        output_folder_final="$output_folder"/"$mice_flows"_mice/"$threads""_cores"/"packet_sample_${packets}_${window_size}"/"loop_$i/"
                    elif [[ $sampling_mode == "proposal" ]]; then
                        output_folder_final="$output_folder"/"$mice_flows"_mice/"$threads""_cores"/"proposal_${sample_config}"/"loop_$i/"
                    
                    fi

                    if [[ "$0" != /* ]]; then
                        output_folder_final="$source_folder"/"$output_folder_final"
                    fi
                    mkdir -p "$output_folder_final"

                    if [[ -v sampling_config_file ]]; then
                        cargo build --manifest-path $ebpf_sampling_folder/Cargo.toml
                        sudo numactl -C $xdp_core $ebpf_sampling_folder/target/debug/sampling -i $suricata_interface -s $sampling_config_file > "$output_folder_final"/sampling.log 2>&1 &
                        sampling_pid=$!
                    elif [[ $sampling_mode == *"proposal"* ]]; then
                        cargo build --manifest-path $proposal_folder/Cargo.toml
                        sudo numactl -C $xdp_core $proposal_folder/target/debug/proposal -i $suricata_interface -s "$output_folder_final" -c $suricata_cores_range -t "$sample_config" > "$output_folder_final"/proposal.log 2>&1 &
                        sampling_pid=$!
                    fi
                    
                    sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S $ruleset --af-packet=$suricata_interface -l "$output_folder_final" -D
                   
                    echo "Setting up TCPReplay..." 
                    bash $source_folder/utils/tcpreplay_multi_pcaps.sh $pcaps_folder $tcpreplay_cores $tx_interface $output_folder_final &
                    
                    echo "Configuring TRex..." 
                    cd $trex_folder
                    sudo ./t-rex-64 -i  > "$output_folder_final"/trex_server.log 2>&1 &
                    trex_pid=$!
                    sleep 5

                    cd $source_folder
                    echo "Started mpstat"
                    mpstat -o JSON -P $suricata_cores_range 1 $time_to_monitor > "$output_folder_final"/cpu_usage.log 2>&1 &
                    echo "Setting up RX and TX monitors"
                    bash monitoring/if_monitor_no_netns.sh $suricata_interface $tx_interface $time_to_monitor "$output_folder_final" &
                    monitor_pid=$!
                    sleep 7

                    echo "Sending traffic with TRex..." 
                    python3 ../etc/trex/elephants_mice.py -d $time_to_run -e $elephant_flows -m $mice_flows -r "$rate""%" -l "$output_folder_final"/trex.log

                    echo "Finished sending traffic"
                    if [[ -f /usr/local/var/run/suricata.pid ]]; then
                        echo "Stopping Suricata..."
                        sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
                        sudo rm /usr/local/var/run/suricata.pid
                    fi
                    sudo kill -INT $trex_pid
                    sudo rm -rf /dev/hugepages/*
                    sudo rm -rf /mnt/huge/*

                    if [[ -v sampling_pid ]]; then
                        echo "Stopping sampling process..."
                        sudo kill -INT $sampling_pid
                    fi

                    echo "Waiting for monitor to finish..."
                    wait $monitor_pid

                    sleep 5
                    printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' - 
                    exit
                done
            done
        done    
    done
done


            