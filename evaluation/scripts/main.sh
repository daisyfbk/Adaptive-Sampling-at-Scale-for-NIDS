#!/bin/bash

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "Usage: $0 <mode> <output_folder> <loops>" 
    echo "  mode: no_background | normal | fluctuating"
    echo "  output_folder: path to the output folder"
    echo "  loops: number of loops to run (default: 1)"
    exit 1
fi

mode=$1
output_folder=$2
loops=${3:-1}

if [[ "$mode" != "no_background" && "$mode" != "normal" && "$mode" != "fluctuating" ]]; then
    echo "Invalid mode: $mode. Must be one of: no_background, normal or fluctuating"
    exit 1
fi

source_folder="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"

echo "Source folder: $source_folder"

### "Outside" side settings where no suricata runs
tx_host="rising"
tx_ip="10.231.0.101"
tx_interface="ens16f1np1"

tcpreplay_cores="1-4"
trex_cores="2-7"

trex_folder="/opt/trex/v3.08/" # Defaul installation path
trex_experiments_folder="~/trex_code/" # Crerate a trex_code folder in the home directory of the tx_host and copy the pcaps and scripts to it

### CCTRACK settings
cctrack_folder=$source_folder"/../../../cctrack/"

### "Suricata" side settings where suricata runs
suricata_interface="ens1f0np0"

ebpf_sampling_folder=$source_folder"/../../baseline_strategies/"
proposal_folder=$source_folder"/../../proposal/"

config=$source_folder/../etc/config/suricata.yaml
ruleset=$source_folder/../../rulesets/emerging-all.rules

rx_nic_cores="9-47"
rx_nic_cores_num=39

xdp_core="9"

suricata_management_core="9-10"
suricata_threads=(16)

bash ./utils/setup.sh $suricata_interface $rx_nic_cores_num $rx_nic_cores

# Experiment settings
time_to_monitor=100
time_to_run=60
time_to_send_pcaps=50

flows_file_configs=("4000000_AGH.txt 35" "4000000_BRAS.txt 10"  "4000000_CICIDS2017_Monday.txt 30")

# fluctuating mode settings is different since it only applies to one traffic model
if [[ "$mode" == "fluctuating" ]]; then
    flows_file_configs=("4000000_CICIDS2017_Monday.txt 30")
fi

stategies=("no_sampling" "no_sampling_pfring" "proposal" "flow_packet_sample" "queue_packet_sample" "cctrack") # Keep this order

# Static flow sampling configurations (packets window_size)
flow_packet_sample_n=("1000" "500" "100" "50" "25" "10")
flow_packet_sample_t=("60" "15") 
for packets in "${flow_packet_sample_n[@]}"; do
    for window_size in "${flow_packet_sample_t[@]}"; do
        flow_packet_sample_configs+=("$packets $window_size")
    done
done

# Packet sampling configurations
queue_packet_sample_configs=("20" "2")

## CCTrack settings
fill_level=4

# Proposal settings
proposal_cpu_thresholds=("65.0")
proposal_monitoring_iterval_ms=("125")

### (CPU TEST) Proposal configurations (CPU threshold, monitoring interval) for CPU test. For doing the CPU test, uncomment these values and comment the ones below
# proposal_cpu_thresholds=("0.0" "5.0" "10.0" "15.0" "20.0" "25.0" "30.0" "35.0" "40.0" "45.0" "50.0" "55.0" "60.0" "65.0" "70.0" "75.0" "80.0" "85.0" "90.0" "95.0" "100.0")
# proposal_monitoring_iterval_ms=("125" "500" "1000")
for threshold in "${proposal_cpu_thresholds[@]}"; do
    for interval in "${proposal_monitoring_iterval_ms[@]}"; do
        proposal_configs+=("$threshold $interval")
    done
done

printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '#'
echo "Starting performance experiment --- Mode: $mode; Loops: $loops; Ruleset: $ruleset; config: $config;\n"
for flows_file_config in "${flows_file_configs[@]}"; do
    read -r flows_file rate <<< "$flows_file_config"

    for threads in "${suricata_threads[@]}"; do
        suricata_thread_range="11-$(($threads + 10))"
        suricata_cores_range="9-$(($threads + 10))"

        sed -i "/af-packet:/,/cluster-id/ s/threads: .*/threads: $threads /" $config
        sed -i "/worker-cpu-set:/,/mode/ s/cpu: .*/cpu: [ $suricata_thread_range ]/" $config
        sed -i "/pfring:/,/cluster-id/ s/threads: .*/threads: $threads /" $config
        
        for sampling_mode in "${stategies[@]}"; do
            ### (CPU TEST) Only run the proposal, uncomment if doing the CPU test
            # if [[ $sampling_mode != *"proposal"* ]]; then
            #     continue
            # fi
            # Determine which configurations to use based on sampling mode
            if [[ $sampling_mode == *"flow_packet_sample"* ]]; then
                sampling_configs=("${flow_packet_sample_configs[@]}")
                sampling_config_file=$ebpf_sampling_folder/etc/flow_packet_sample.json
            elif [[ $sampling_mode == *"queue_packet_sample"* ]]; then
                sampling_configs=("${queue_packet_sample_configs[@]}")
                sampling_config_file=$ebpf_sampling_folder/etc/queue_packet_sample.json
            elif [[ $sampling_mode == *"proposal"* ]]; then
                sampling_configs=("${proposal_configs[@]}")
                sampling_config_file=$proposal_folder/src/utils/constants.rs
            else
                sampling_configs=("dummy") # For no_sampling, use a single dummy config
                unset sampling_config_file
            fi

            echo "Running sampling mode: $sampling_mode with Suricata threads: $threads"
            for sample_config in "${sampling_configs[@]}"; do
                echo "Sample config: $sample_config"
                # Update the sampling config in the JSON configuration file (only for sampling modes)
                if [[ $sampling_mode == *"flow_packet_sample"* ]]; then
                    read -r packets window_size <<< "$sample_config"
                    echo "Updating sampling config: packets=$packets, window_size=$window_size"
                    sed -i "s/\"packets\":.*/\"packets\": $packets,/" $sampling_config_file
                    sed -i "s/\"window_size\":.*/\"window_size\": $window_size/" $sampling_config_file
                elif [[ $sampling_mode == *"queue_packet_sample"* ]]; then
                    read -r packets <<< "$sample_config"
                    echo "Updating sampling config: packets=$packets"
                    sed -i "s/\"packets\":.*/\"packets\": $packets/" $sampling_config_file
                elif [[ $sampling_mode == "proposal" ]]; then
                    read -r threshold interval <<< "$sample_config"
                    echo "Updating proposal config: CPU threshold=$threshold, monitoring interval=$interval"
                    sed -i "s/CPU_USAGE_LIMIT: f32 =.*/CPU_USAGE_LIMIT: f32 =  $threshold;/" $sampling_config_file
                    sed -i "s/MONITORING_INTERVAL: u64 =.*/MONITORING_INTERVAL: u64 =  $interval;/" $sampling_config_file
                fi
                for i in $(seq 1 $loops); do
                    # Reload modules for every loop to ensure a clean state
                    if [[ $sampling_mode == *"cctrack"* ]] || [[ $sampling_mode == *"no_sampling_pfring"* ]]; then
                        if lsmod | grep -q cctrack_plugin; then
                            sudo rmmod cctrack_plugin
                        fi
                        if lsmod | grep -q pf_ring; then
                            sudo rmmod pf_ring
                        fi
                        sleep 5
                        cd $cctrack_folder/code/PF_RING-9.3.0/kernel/
                        sudo insmod pf_ring.ko min_num_slots=171000 enable_tx_capture=0
                        if [[ $sampling_mode == *"cctrack"* ]]; then
                            cd $cctrack_folder/code/PF_RING-9.3.0/kernel/plugins/
                            sudo insmod cctrack_plugin.ko ht_size=335544320 K_I_dividend=1 K_I_divisor=1073 K_D_dividend=1500 \
                                    K_D_divisor=1 K_P_divisor=1 K_P_dividend=3333333 inertia=8 sample_limit=1100000 buffer_target_fill_level=$fill_level inertia_pkt=1 warn_min_sample_rate=64
                        fi
                        cd $source_folder
                        sleep 5
                    fi

                    output_folder_temp="$output_folder"/"$mode"/"$threads""_cores"/
                    if [[ $mode == "normal" ]]; then
                        output_folder_temp="$output_folder"/"$mode"_$(basename $flows_file .txt)/"$threads""_cores"/
                    fi

                    output_folder_final=$output_folder_temp/$sampling_mode/"loop_$i/"
                    if [[ $sampling_mode == *"flow_packet_sample"* ]]; then
                        output_folder_final=$output_folder_temp/"flow_packet_sample_${packets}_${window_size}"/"loop_$i/"
                    elif [[ $sampling_mode == *"queue_packet_sample"* ]]; then
                        output_folder_final=$output_folder_temp/"queue_packet_sample_${packets}"/"loop_$i/"
                    elif [[ $sampling_mode == "proposal" ]]; then
                        output_folder_final=$output_folder_temp/"proposal_${threshold}_${interval}"/"loop_$i/"
                    fi

                    if [[ "$0" != /* ]]; then
                        output_folder_final="$source_folder"/"$output_folder_final"
                    fi
                    mkdir -p "$output_folder_final"
                    rm -f "$output_folder_final"/*

                    # Start sampling/proposal if needed
                    if [[ ( ($sampling_mode == *"queue"*) || ($sampling_mode == *"flow"*) ) && -v sampling_config_file ]]; then
                        cargo build --manifest-path $ebpf_sampling_folder/Cargo.toml
                        sudo numactl -C $xdp_core $ebpf_sampling_folder/target/debug/baseline_strategies -i $suricata_interface -s $sampling_config_file > "$output_folder_final"/sampling.log 2>&1 &
                        sampling_pid=$!
                    elif [[ $sampling_mode == *"proposal"* && -v sampling_config_file ]]; then
                        echo $proposal_folder
                        cargo build --manifest-path $proposal_folder/Cargo.toml
                        sudo numactl -C $xdp_core $proposal_folder/target/debug/proposal -i $suricata_interface -s "$output_folder_final" -c $suricata_cores_range > "$output_folder_final"/sampling.log 2>&1 &
                        sampling_pid=$!
                    fi
                    
                    printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '-'
                    if [[ $sampling_mode == *"cctrack"* ]] || [[ $sampling_mode == *"no_sampling_pfring"* ]]; then
                        sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S $ruleset --pfring=$suricata_interface -l "$output_folder_final" -D
                    else
                        sudo numactl -C $suricata_cores_range suricata -vvvv -c $config -S $ruleset --af-packet=$suricata_interface -l "$output_folder_final" -D
                    fi
                    printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '-'
                    
                    echo "Starting mpstat and RX/TX monitoring..."
                    mpstat -o JSON -P $suricata_cores_range 1 $time_to_monitor > "$output_folder_final"/cpu_usage.log 2>&1 &
                    bash monitoring/monitor_interface.sh $suricata_interface rx $time_to_monitor "$output_folder_final" &
                    monitor_pid=$!

                    printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '-'
                    echo "Sending Traffic with TCPReplay..."
                    time_to_wait_pcaps=15
                    # AGH takes longer for TREX to start sending, so we set a longer waiting time for the pcaps to be sent
                    if [[ "$flows_file" == *"AGH"* ]]; then
                        time_to_wait_pcaps=35
                    fi
                    ssh $tx_host@$tx_ip "mkdir -p $trex_experiments_folder/out/"
                    ssh $tx_host@$tx_ip "rm -f $trex_experiments_folder/out/*"
                    ssh $tx_host@$tx_ip "bash $trex_experiments_folder/tcpreplay_multi_pcaps.sh $trex_experiments_folder/pcaps/ $tx_interface $time_to_wait_pcaps $time_to_send_pcaps $trex_experiments_folder/out/" &
                    tcpreplay_pid=$!

                    # --- Mode-specific traffic generation and monitoring ---
                    if [[ "$mode" != "no_background" ]]; then
                        ssh $tx_host@$tx_ip "cd $trex_folder && sudo ./t-rex-64 -i" > "$output_folder_final"/trex_server.log 2>&1 &
                        sleep 5
                        printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '-'
                        if [[ $mode == "fluctuating" ]]; then
                            ssh $tx_host@$tx_ip "source ~/trex_venv/bin/activate && python3 $trex_experiments_folder/flows_and_throughput.py -f $flows_file --max_rate $rate -d $time_to_run -t Monday-WorkingHours_throughput.csv -l $trex_experiments_folder/out/trex.log"
                        else
                            ssh $tx_host@$tx_ip "source ~/trex_venv/bin/activate && python3 $trex_experiments_folder/flows_from_file.py -f $flows_file -r $rate -d $time_to_run -l $trex_experiments_folder/out/trex.log"
                        fi
                    fi
                    
                    wait $tcpreplay_pid
                    scp $tx_host@$tx_ip:"$trex_experiments_folder/out/*" "$output_folder_final"

                    if [[ "$sampling_mode" == *"cctrack"* ]] || [[ "$sampling_mode" == *"no_sampling_pfring"* ]]; then
                        cp /proc/net/pf_ring/*$suricata_interface* "$output_folder_final"
                        cp /proc/net/pf_ring/info "$output_folder_final"
                        cp /proc/net/pf_ring/plugins_info "$output_folder_final"
                        if [[ -f /proc/cctrack_stats_pid ]]; then
                            cp /proc/cctrack_stats* "$output_folder_final"
                        fi
                    fi

                    # --- Cleanup ---
                    echo "Finished sending traffic"
                    if [[ -f /usr/local/var/run/suricata.pid ]]; then
                        echo "Stopping Suricata..."
                        sudo kill -INT $(cat /usr/local/var/run/suricata.pid)
                        suricata_pid=$(cat /usr/local/var/run/suricata.pid)
                        while [ -e /proc/$suricata_pid ]
                        do
                            echo "Suricata: $suricata_pid is still running"
                            sleep 2
                        done
                        echo "Suricata $suricata_pid has finished"
                        if [[ -f /usr/local/var/run/suricata.pid ]]; then
                            sudo rm /usr/local/var/run/suricata.pid
                        fi
                    fi

                    if [[ "$mode" != "no_background" ]]; then
                        ssh $tx_host@$tx_ip "sudo rm -rf /dev/hugepages/*"
                        ssh $tx_host@$tx_ip "sudo rm -rf /mnt/huge/*"
                        ssh $tx_host@$tx_ip "sudo pkill -f t-rex-64"
                    fi

                    if [[ -v sampling_pid ]]; then
                        echo "Stopping sampling process..."
                        sudo kill -INT $sampling_pid
                        while [ -e /proc/$sampling_pid ]
                        do
                            echo "Sampling process: $sampling_pid is still running"
                            sleep 2
                        done
                        echo "Sampling process $sampling_pid has finished"
                    fi

                    if lsmod | grep -q cctrack_plugin; then
                        sudo rmmod cctrack_plugin
                    fi
                    
                    if lsmod | grep -q pf_ring; then
                        sudo rmmod pf_ring
                    fi

                    echo "Waiting for monitor to finish..."
                    wait $monitor_pid
                    echo "Monitor process $monitor_pid has finished"
                    
                    sleep 10
                    printf '%*s\n\n' "${COLUMNS:-$(tput cols)}" '' | tr ' ' '-'
                done
            done    
        done
    done

    if [[ "$mode" == "no_background" ]]; then
        break
    fi
done