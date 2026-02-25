### "Outside" side settings where no suricata runs"
source_interface="ens1f0np0"

### "Suricata" side settings where suricata runs
suricata_namespace="dpu2"
suricata_interface="ens3f0np0"

pktgen_folder="/home/hbeckerbrum/installed_from_source/Pktgen-DPDK/"
ebpf_sampling_folder="/home/hbeckerbrum/NIDS_project/sampling/"

if [ "$#" -ne 4 ]; then
    echo "Usage: $0 <pktgen_script> <pcap_folders> <output_folder> <sampling_config_folder>"
    exit 1
fi

pktgen_script=$1
pcap_folder=$2
output_folder=$3 # Relative or absolute?
sampling_config_folder=$4

# Experiment settings
loops=1
time_to_monitor=20
time_to_run=10

# Cores setup
suricata_management_core="7-10"
suricata_threads=(8) #(8 16 32)

# Config indicator
change_start_str="af-packet"
change_end_str="cluster-id"

rx_nic_cores="6-47"
rx_nic_cores_num=42

xdp_core="5"

sed -i "s/time_to_run = .*/time_to_run = $time_to_run/" $pktgen_script

config=./../etc/config/suricata_af_packet.yaml
ruleset=./../etc/rulesets/emerging-all.rules

printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '#'
echo "Starting performance experiment --- Ruleset: $ruleset; config: $config;"
printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
for threads in "${suricata_threads[@]}"; do
    suricata_thread_range="11-$(($threads + 10))"
    suricata_cores_range="7-$(($threads + 10))"

    sudo ethtool -K $suricata_interface rxhash on ntuple on
    sudo ethtool -A $suricata_interface rx off
    sudo ethtool -C $suricata_interface adaptive-rx off adaptive-tx off rx-usecs 0 rx-frames 0
    sudo ethtool -G $suricata_interface rx 8192
    sudo ethtool -X $suricata_interface hfunc toeplitz
    sudo ethtool -L $suricata_interface combined $rx_nic_cores_num
    sudo set_irq_affinity_cpulist.sh $rx_nic_cores $suricata_interface
    sudo ip link set dev $suricata_interface xdp off

    if [[ $config == *"dpdk"* ]]; then
        change_start_str="dpdk"
        change_end_str="interrupt-mode"
    fi
    sed -i "/$change_start_str:/,/$change_start_str/ s/threads: .*/threads: $threads /" $config
    sed -i "/worker-cpu-set:/,/mode/ s/cpu: .*/cpu: [ $suricata_thread_range ]/" $config
    for pcap in $pcap_folder/*.pcap; do
        pcap_name=$(basename "$pcap" .pcap)
        if [[ $pcap_name != *"2015"* ]]; then
            continue
        fi

        stategies=("no_sampling" "flow_sample")
        for sampling_mode in "${stategies[@]}"; do
            if [[ $sampling_mode != "flow_sample" ]]; then
                continue
            fi

            # Update pktgen script with the number of packets in the pcap and the rate
            if [[ $sampling_mode == "baseline" ]]; then
                num_of_packets=$(tshark -r $pcap | wc -l)
                sed -i "s/pktgen.set(port, \"count\", .*/pktgen.set(port, \"count\", $num_of_packets)/" $pktgen_script
                sed -i "s/pktgen.set(port, \"rate\", .*/pktgen.set(port, \"rate\", 1)/" $pktgen_script
            fi

            if [[ $sampling_mode == "flow_sample" ]]; then
                sampling_config_file=$sampling_config_folder/flow_sample.json
            fi

            for i in $(seq 1 $loops); do
                config_base=$(basename "$config" .yaml)
                config_name="${config_base#*_}"

                if [[ $sampling_mode == "baseline" ]]; then
                    output_folder_final="$output_folder"/"$pcap_name"/$sampling_mode/
                else
                    output_folder_final="$output_folder"/"$pcap_name"/"$threads""_cores"/$sampling_mode/"loop_$i/"
                fi

                source_folder=$(pwd)
                if [[ "$0" != /* ]]; then
                    output_folder_final="$source_folder"/"$output_folder_final"
                fi
                mkdir -p "$output_folder_final"
                sed -i "s|output_folder = .*|output_folder = \"$output_folder_final\"|" $pktgen_script

                if [[ -v sampling_config_file && "$sampling_mode" == "flow_sample" ]]; then
                    cargo build --manifest-path $ebpf_sampling_folder/Cargo.toml
                    sudo numactl -C$xdp_core $ebpf_sampling_folder/target/debug/sampling -i $suricata_interface -s $sampling_config_file > "$output_folder_final"/sampling.log 2>&1 &
                    sampling_pid=$!
                fi

                if [[ $config_base == *"af_xdp"* ]]; then
                    sudo ip link set dev $suricata_interface xdp off
                    sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S "$(pwd)/"$ruleset --af-xdp=$suricata_interface -l "$output_folder_final" -D
                elif [[ $config_base == *"af_packet"* ]]; then
                    sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S "$(pwd)/"$ruleset --af-packet=$suricata_interface -l "$output_folder_final" -D
                elif [[ $config_base == *"dpdk"* ]]; then
                    sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S "$(pwd)/"$ruleset --dpdk -l "$output_folder_final" -D
                else
                    sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S "$(pwd)/"$ruleset --pcap=$suricata_interface -l "$output_folder_final" -D
                fi
                sleep 8

                printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
                echo "Started mpstat"
                mpstat -o JSON -P $suricata_cores_range 1 $time_to_monitor > "$output_folder_final"/cpu_usage.log 2>&1 &

                echo "Setting up RX and TX monitors"
                bash monitoring/if_monitor_no_netns.sh $suricata_interface $source_interface $time_to_monitor "$output_folder_final" &
                monitor_pid=$!

                printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' -
                echo "Sending traffic with Pktgen..." 
                cd $pktgen_folder
                sudo ./builddir/app/pktgen -l 0-4 -n 4 --proc-type auto --a 0000:01:00.0 -- -v -T -N -m "[1:4].0" -s 0:$pcap -f $pktgen_script
                sleep 5
                reset
                cd $source_folder

                echo "Finished sending traffic"
                echo "Waiting for monitor to finish..."
                wait $monitor_pid
                if [[ -f /usr/local/var/run/suricata.pid ]]; then
                    sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
                    sudo rm /usr/local/var/run/suricata.pid
                fi
                sudo rm -rf /dev/hugepages/*
                if [[ -v sampling_config_file ]]; then
                    sudo kill -SIGINT $sampling_pid
                fi

                sleep 3
                printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' - 
            done
        done    
    done
done


            