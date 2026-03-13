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
pktgen_folder="/home/hbeckerbrum/installed_from_source/Pktgen-DPDK/"
pcaps_folder=$pktgen_folder/pcap/
ebpf_sampling_folder="/home/hbeckerbrum/NIDS_project/sampling/"
proposal_folder="/home/hbeckerbrum/NIDS_project/proposal/"

pktgen_script=$source_folder/../etc/pktgen/pcaps.lua
config=$source_folder/../etc/config/suricata_af_packet.yaml
ruleset=$source_folder/../etc/rulesets/emerging-all.rules

# Cores setup

tcpreplay_cores="1-4"
trex_cores="1-8"

rx_nic_cores="10-47"
rx_nic_cores_num=38

xdp_core="9"

suricata_management_core="9-10"
suricata_threads=(8) #(8 16 32)

bash ./utils/setup.sh $suricata_interface $rx_nic_cores_num $rx_nic_cores

# Experiment settings
loops=1
time_to_monitor=80
time_to_run=60
rate=60
stategies=("no_sampling" "proposal" "flow_sample" "packet_sample")

# Small Elephants
# elephant_flows=(10000)
# mice_flows_values=(100000)

# Big elephants
elephant_flows=(10)
mice_flows_values=(1000 10000 100000)

printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '#'
echo "Starting performance experiment --- Ruleset: $ruleset; config: $config;\n"
for threads in "${suricata_threads[@]}"; do
    suricata_thread_range="11-$(($threads + 10))"
    suricata_cores_range="9-$(($threads + 10))"

    sed -i "/af-packet:/,/cluster-id/ s/threads: .*/threads: $threads /" $config
    sed -i "/worker-cpu-set:/,/mode/ s/cpu: .*/cpu: [ $suricata_thread_range ]/" $config
    
    for mice_flows in "${mice_flows_values[@]}"; do
        for sampling_mode in "${stategies[@]}"; do
            if [[ $sampling_mode != *"proposal"* ]]; then # && $sampling_mode != *"packet_sample"* ]]; then
                continue
            fi
            unset sampling_config_file

            if [[ $sampling_mode == *"flow_sample"* ]]; then
                sampling_config_file=$ebpf_sampling_folder/etc/flow_sample.json
            elif [[ $sampling_mode == *"packet_sample"* ]]; then
                sampling_config_file=$ebpf_sampling_folder/etc/packet_sample.json
            fi

            for i in $(seq 1 $loops); do
                config_base=$(basename "$config" .yaml)
                config_name="${config_base#*_}"

                output_folder_final="$output_folder"/"$pcap_name"/"$mice_flows"_mice/"$threads""_cores"/$sampling_mode/"loop_$i/"
                if [[ "$0" != /* ]]; then
                    output_folder_final="$source_folder"/"$output_folder_final"
                fi
                mkdir -p "$output_folder_final"
                sed -i "s|output_folder = .*|output_folder = \"$output_folder_final\"|" $pktgen_script

                if [[ -v sampling_config_file ]]; then
                    cargo build --manifest-path $ebpf_sampling_folder/Cargo.toml
                    sudo numactl -C $xdp_core $ebpf_sampling_folder/target/debug/sampling -i $suricata_interface -s $sampling_config_file > "$output_folder_final"/sampling.log 2>&1 &
                    sampling_pid=$!
                elif [[ $sampling_mode == *"proposal"* ]]; then
                    cargo build --manifest-path $proposal_folder/Cargo.toml
                    sudo numactl -C $xdp_core $proposal_folder/target/debug/proposal -i $suricata_interface -s "$output_folder_final" -c $suricata_cores_range  > "$output_folder_final"/proposal.log 2>&1 &
                    sampling_pid=$!
                fi

                sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S $ruleset --af-packet=$suricata_interface -l "$output_folder_final" -D
                printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
                echo "Setting up TCPReplay..." 
                bash $source_folder/utils/tcpreplay_multi_pcaps.sh $pcaps_folder $tcpreplay_cores $tx_interface $output_folder_final &

                echo "Configuring TRex..." 
                cd $trex_folder
                sudo ./t-rex-64 -i  > "$output_folder_final"/trex_server.log 2>&1 &
                trex_pid=$!
                sleep 10

                cd $source_folder
                echo "Started mpstat"
                mpstat -o JSON -P $suricata_cores_range 1 $time_to_monitor > "$output_folder_final"/cpu_usage.log 2>&1 &
                echo "Setting up RX and TX monitors"
                bash monitoring/if_monitor_no_netns.sh $suricata_interface $tx_interface $time_to_monitor "$output_folder_final" &
                monitor_pid=$!
                sleep 2

                echo "Sending traffic with Pktgen and TRex..." 
                python3 ../etc/trex/elephants_mice.py -d $time_to_run -e $elephant_flows -m $mice_flows -r "$rate""%" -l "$output_folder_final"/trex.log

                echo "Finished sending traffic"
                echo "Waiting for monitor to finish..."
                wait $monitor_pid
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

                sleep 5
                printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' - 
                exit
            done
        done    
    done
done


            