import argparse
import os
import json
import re
import matplotlib.pyplot as plt
import numpy as np

def parse_suricata_log(path, name="suricata.log"):
    suricata_log_path = os.path.join(path, name)
    total_packets = 0
    alerts = 0
    if os.path.exists(suricata_log_path):
        with open(suricata_log_path, 'r') as f:
            for line in f:
                if "counters: Alerts:" in line:
                    alerts_match = re.search(r'Alerts:\s*(\d+)', line)
                    if alerts_match:
                        alerts = int(alerts_match.group(1))

                if "packets:" in line and "drops:" in line:
                    packets = re.search(r'packets:\s*(\d+)', line)
                    drops = re.search(r'drops:\s*(\d+)', line)
                    if packets and drops:
                        total_packets = int(packets.group(1))
    
    return total_packets, alerts

def parse_stats_log(path, name="stats.log"):
    total_packets = 0    
    total_drops = 0
    stats_log_path = os.path.join(path, name)
    if os.path.exists(stats_log_path):
        with open(stats_log_path, 'r') as f:
            lines = f.readlines()
            for line in reversed(lines):
                if "decoder.pkts" in line:
                    total_processed_match = re.search(r'(\d+)$', line)
                    if total_processed_match:
                        total_packets = int(total_processed_match.group(1))
    
                # capture.kernel_drops appear after decoder.pkts starting from the end of the file
                if "capture.kernel_drops" in line:
                    drops_match = re.search(r'(\d+)$', line)
                    if drops_match:
                        total_drops = int(drops_match.group(1))
                        total_packets += total_drops
                    break

                if "capture.kernel_packets" in line:
                    break
    
    return total_packets, total_drops

def parse_eve_json(path, name="eve.json"):
    eve_file = os.path.join(path, name)

    alerts_already_seen = {}
    unique_alerts = set()
    unique_signatures = set()
    flows = set()
    if os.path.exists(eve_file):
        with open(eve_file, 'r') as f:
            for line in f.readlines():
                parsed_line = json.loads(line)
                if parsed_line .get("event_type") == "flow":
                    flow_five_tuple = f"{parsed_line.get('src_ip', '')}:{parsed_line.get('src_port', '')} -> {parsed_line.get('dest_ip', '')}:{parsed_line.get('dest_port', '')} ({parsed_line.get('proto', '')})"
                    reversed_flow_five_tuple = f"{parsed_line.get('dest_ip', '')}:{parsed_line.get('dest_port', '')} -> {parsed_line.get('src_ip', '')}:{parsed_line.get('src_port', '')} ({parsed_line.get('proto', '')})"
                    flows.add(flow_five_tuple)
                    flows.add(reversed_flow_five_tuple)
                elif parsed_line.get("event_type") == "alert":
                    flow_five_tuple = f"{parsed_line.get('src_ip', '')}:{parsed_line.get('src_port', '')} -> {parsed_line.get('dest_ip', '')}:{parsed_line.get('dest_port', '')} ({parsed_line.get('proto', '')})"
                    if flow_five_tuple not in alerts_already_seen:
                        alerts_already_seen[flow_five_tuple] = {}

                    alert_data = parsed_line.get("alert", {})
                    signature_key = f"{alert_data.get('gid', '')}:{alert_data.get('signature_id', '')}:{alert_data.get('rev', '')}"
                    if signature_key not in alerts_already_seen[flow_five_tuple]:
                        alerts_already_seen[flow_five_tuple][signature_key] = 1
                        unique_alerts.add(flow_five_tuple + " - " + signature_key)
                    else:
                        alerts_already_seen[flow_five_tuple][signature_key] += 1

                    if signature_key not in unique_signatures:
                        unique_signatures.add(signature_key)

    return flows, alerts_already_seen, unique_alerts, unique_signatures

def parse_rx_log(path, name="throughput.log"):
    rx_log_path = os.path.join(path, name)
    packets_rx = 0
    if os.path.exists(rx_log_path):
        with open(rx_log_path, 'r') as f:
            packets_rx = f.readlines()[-2].split()[0]
          
    return int(packets_rx)

def parse_xdp_log(path, name="sampling.log"):
    xdp_log_path = os.path.join(path, name)
    packets_rx = 0
    if os.path.exists(xdp_log_path):
        with open(xdp_log_path, 'r') as f:
            for line in reversed(f.readlines()):
                if "Total packets" in line:
                    packets_rx = line.split(":")[-1].strip()
                    break
          
    return int(packets_rx)

def parse_pktgen_log(path, name="pktgen.log"):
    total_packets = 0
    pktgen_log_path = os.path.join(path, name)
    if os.path.exists(pktgen_log_path):
        with open(pktgen_log_path, 'r') as f:
            for line in f:
                if "opackets" in line:
                    total_packets = int(line.split(":")[1].strip())
                    break
   
    return total_packets

def parse_tcpreplay(path, name="tcpreplay_output.txt"):
    total_packets = 0
    tcpreplay_log_path = os.path.join(path, name)
    if os.path.exists(tcpreplay_log_path):
        with open(tcpreplay_log_path, 'r') as f:
            for line in f:
                if "Successful packets:" in line:
                    total_packets+= int(line.split(":")[1].strip())
   
    return total_packets

def parse_trex_log(path, name="trex.log"):
    packets_sent = 0
    trex_log_path = os.path.join(path, name)
    if os.path.exists(trex_log_path):
        with open(trex_log_path, 'r') as f:
            try:
                data = json.load(f)
                packets_sent = data["total"]["opackets"]
            except json.JSONDecodeError:
                print(f"Error decoding JSON from {trex_log_path}")

    return int(packets_sent)

def parse_cpu_usage_log(path, name="cpu_usage.log"):
    cpu_usage_list = []
    
    cpu_usage_path = os.path.join(path, name)
    if os.path.exists(cpu_usage_path):
        with open(cpu_usage_path, 'r') as f:
            content = f.read()
            try:
                data = json.loads(content)["sysstat"]["hosts"][0]
                if "statistics" in data:
                    stats = data["statistics"]
                    for data_dict in stats:
                        total_usage_per_timestamp = 0
                        for cpu_data in data_dict["cpu-load"]:
                            usage = 100 - cpu_data["idle"]
                            total_usage_per_timestamp += usage
                        cpu_usage_list.append(total_usage_per_timestamp / len(data_dict["cpu-load"]))
            except json.JSONDecodeError:
                cpu_usage_list = []
    
    return cpu_usage_list

def process_baseline(input_folder, parsed_results):
    baseline_folder = os.path.join(input_folder, "baseline")
    if os.path.isdir(baseline_folder):
        strategy = "baseline"
        if strategy not in parsed_results:
            parsed_results[strategy] = {}
        
        packets, alerts = parse_suricata_log(baseline_folder)
        total_packets, drops = parse_stats_log(baseline_folder)
        flows, alerts_already_seen, unique_alerts, unique_signatures = parse_eve_json(baseline_folder)

        result_loop = {
            "strategy": strategy,
            "packets": total_packets,
            # "flows": flows,
            "alerts_count": alerts,
            "alerts": alerts_already_seen,
            "unique_signatures": unique_signatures,
            "unique_alerts": unique_alerts
        }
        parsed_results[strategy] = result_loop

def process_non_baseline(input_folder, cores, parsed_results, folders_to_skip=None):
    cores = cores.split("_")[0]
    skip_for_core = folders_to_skip.get(cores, set()) if folders_to_skip else set()
    for strategy in os.listdir(input_folder):
        strategy_path = os.path.join(input_folder, strategy)
        if strategy in skip_for_core:
            continue
        if os.path.isdir(strategy_path): 
            if cores not in parsed_results:
                parsed_results[cores] = {}

            if strategy not in parsed_results[cores]:
                parsed_results[cores][strategy] = []
            
            for loop_folder in os.listdir(strategy_path):
                final_folder_path = os.path.join(strategy_path, loop_folder)
               
                background_tx = parse_trex_log(final_folder_path)
                total_tx_packets = parse_tcpreplay(final_folder_path)
                if background_tx > 0:
                    total_tx_packets += background_tx
                
                rx_packets = parse_rx_log(final_folder_path)
                packets, alerts = parse_suricata_log(final_folder_path)
                packets_rx_by_suricata, drops = parse_stats_log(final_folder_path)
                flows, alerts_already_seen, unique_alerts, unique_signatures = parse_eve_json(final_folder_path)
                if "no_sampling" not in strategy:
                    rx_packets = parse_xdp_log(final_folder_path, name="sampling.log" if not "proposal" in strategy else "proposal.log")

                cpu_usage_list = parse_cpu_usage_log(final_folder_path)

                result_loop = {
                    "strategy": strategy,
                    "tx_packets": total_tx_packets,
                    "rx_packets": rx_packets,
                    "packets_filtered_by_xdp": rx_packets - packets_rx_by_suricata,
                    "packets_rx_by_suricata": packets_rx_by_suricata,
                    "drops": drops,
                    # "flows": flows,
                    "alerts_count": alerts,
                    "alerts": alerts_already_seen,
                    "unique_signatures": unique_signatures,
                    "unique_alerts": unique_alerts,
                    "cpu_usage": cpu_usage_list
                }
                parsed_results[cores][strategy].append(result_loop)
             
def parse_folders(input_folder, parsed_results=None, folders_to_skip=None, parse_baseline=True):
    if parsed_results is None:
        parsed_results = {}

    if parse_baseline and "baseline" not in parsed_results:
        process_baseline(input_folder, parsed_results)

    for cores in os.listdir(input_folder):
        cores_folder = os.path.join(input_folder, cores)
        if not os.path.isdir(cores_folder):
            continue
        
        if cores == "baseline":
            continue

        process_non_baseline(cores_folder, cores, parsed_results, folders_to_skip=folders_to_skip)

    # Check alerts not in baseline strategy   
    baseline_signatures = parsed_results["baseline"]["unique_signatures"]
    baseline_alerts = parsed_results["baseline"]["unique_alerts"]
    proposal_missed_alerts = {}
    if baseline_alerts:
        for cores in sorted(parsed_results.keys()):
            if cores != "baseline":
                for strategy in sorted(parsed_results[cores].keys()):
                    non_baseline_alerts = parsed_results[cores][strategy][0]["unique_alerts"]
                    non_baseline_signatures = parsed_results[cores][strategy][0]["unique_signatures"]
                
                    print("Cores Num: ", cores ,"Strategy:", strategy)
                    print("Correct Alerts to Baseline:", len(non_baseline_alerts & baseline_alerts), " Missed Alerts:", len(baseline_alerts - non_baseline_alerts), "Additional Alerts:", len(non_baseline_alerts - baseline_alerts))
                    if "proposal" in strategy:
                        proposal_missed_alerts[strategy] = baseline_alerts - non_baseline_alerts
                       
                    print("Correct Signatures to Baseline:", len(non_baseline_signatures & baseline_signatures), " Missed Signatures:", len(baseline_signatures - non_baseline_signatures))
                    print("MISSED SIGNATURES:", baseline_signatures - non_baseline_signatures)
                    # print("Flows from PCAP in baseline but not in experiment:", len(parsed_results["baseline"]["flows"] - parsed_results[cores][strategy][0]["flows"]))
                    print("Packets TX:", parsed_results[cores][strategy][0]["tx_packets"])
                    print("Packets RX:", parsed_results[cores][strategy][0]["rx_packets"])
                    packets_not_rx_by_os = int(parsed_results[cores][strategy][0]["tx_packets"]) - int(parsed_results[cores][strategy][0]["rx_packets"]) 
                    packets_not_rx_by_os = 0 if packets_not_rx_by_os < 0 else packets_not_rx_by_os
                    print("Packets not RX by OS:", packets_not_rx_by_os)
                    print("Packets RX by Suricata:", parsed_results[cores][strategy][0]["packets_rx_by_suricata"])

                    print(" Packets processed by Suricata:", int(parsed_results[cores][strategy][0]["packets_rx_by_suricata"]) - int(parsed_results[cores][strategy][0]["drops"]))
                    print(" Packets dropped by Suricata:", parsed_results[cores][strategy][0]["drops"])
                    percentage_packets_processed = (int(parsed_results[cores][strategy][0]["packets_rx_by_suricata"]) - int(parsed_results[cores][strategy][0]["drops"])) / int(parsed_results[cores][strategy][0]["tx_packets"]) * 100
                    print(f" Percentage of packets processed by Suricata: {percentage_packets_processed:.2f}%")
                    print("--" * 30)

    return parsed_results, proposal_missed_alerts




def get_parsed_results_strategy_keys(parsed_results):
    strategy_keys = {}
    for cores in parsed_results:
        if cores == "baseline":
            continue
        strategy_keys[cores] = set(parsed_results[cores].keys())
    return strategy_keys

def get_folder_strategy_keys(input_folder):
    strategy_keys = {}
    folder_paths = {}

    for cores in os.listdir(input_folder):
        cores_folder = os.path.join(input_folder, cores)
        if not os.path.isdir(cores_folder) or cores == "baseline":
            continue

        normalized_core = cores.split("_")[0]
        for strategy in os.listdir(cores_folder):
            strategy_path = os.path.join(cores_folder, strategy)
            if not os.path.isdir(strategy_path):
                continue

            strategy_keys.setdefault(normalized_core, set()).add(strategy)
            folder_paths.setdefault(normalized_core, {})[strategy] = strategy_path

    return strategy_keys, folder_paths

def build_folders_to_skip(input_folder, parsed_results):
    json_keys = get_parsed_results_strategy_keys(parsed_results)
    folder_keys, folder_paths = get_folder_strategy_keys(input_folder)

    folders_to_skip_by_core = {}
    folders_to_skip_paths = []

    all_cores = sorted(set(json_keys.keys()) | set(folder_keys.keys()))
    for core in all_cores:
        json_strategies = json_keys.get(core, set())
        disk_strategies = folder_keys.get(core, set())

        matched = json_strategies & disk_strategies
        only_in_json = json_strategies - disk_strategies
        only_in_disk = disk_strategies - json_strategies

        if matched:
            folders_to_skip_by_core[core] = matched
            for strategy in sorted(matched):
                strategy_path = folder_paths.get(core, {}).get(strategy)
                if strategy_path:
                    folders_to_skip_paths.append(strategy_path)

        print(f"Core {core} - matched: {len(matched)}, only_in_json: {len(only_in_json)}, only_in_disk: {len(only_in_disk)}")

    return folders_to_skip_by_core, sorted(folders_to_skip_paths)




def serialize_sets(obj):
    if isinstance(obj, set):
        return {"__type__": "set", "items": sorted(obj)}

    return obj

def save_to_intermediate_file(parsed_results, output_folder):
    output_path = os.path.join(output_folder, "parsed_results.json")
    with open(output_path, 'w') as f:
        json.dump(parsed_results, f, indent=4, default=serialize_sets)

def deserialize_sets(obj):
    if isinstance(obj, dict) and obj.get("__type__") == "set":
        return set(obj.get("items", []))

    return obj

def _normalize_legacy_set_fields(parsed_results):
    # Backward compatibility for old JSON files where sets were stored as plain lists.
    if "baseline" in parsed_results:
        for key in ["unique_signatures", "unique_alerts"]:
            if isinstance(parsed_results["baseline"].get(key), list):
                parsed_results["baseline"][key] = set(parsed_results["baseline"][key])

    for cores in parsed_results:
        if cores == "baseline":
            continue
        for strategy in parsed_results[cores]:
            for run in parsed_results[cores][strategy]:
                for key in ["unique_signatures", "unique_alerts"]:
                    if isinstance(run.get(key), list):
                        run[key] = set(run[key])

    return parsed_results

def read_from_intermediate_file(input_folder):
    input_path = os.path.join(input_folder, "parsed_results.json")
    with open(input_path, 'r') as f:
        parsed_results = json.load(f, object_hook=deserialize_sets)
    return _normalize_legacy_set_fields(parsed_results)




def get_strategies_and_names(parsed_results, cores):
    strategies = sorted(
        parsed_results[cores].keys(),
        key=lambda s: (
            0 if s == "no_sampling" else
            1 if "queue_packet_sample_2" in s else
            2 if "queue_packet_sample_20" in s else
            3 if "flow_packet_sample_500" in s else
            4 if "flow_packet_sample_10_" in s else
            5 if "flow_packet_sample_50_60" in s else
            6 if "flow_packet_sample_100_60" in s else
            7 if "proposal" in s else 8
        )
    )
    strategies_names = []
    for strategy in strategies:
        if strategy == "no_sampling":
            strategies_names.append("No Sampling")
        elif "flow_packet_sample" in strategy:
            split_text = strategy.split("_")
            n = split_text[-2]
            t = split_text[-1]
            strategies_names.append(f"FP N={n},T={t}s")
        elif "queue_packet_sample" in strategy:
            split_text = strategy.split("_")
            n = split_text[-1]
            strategies_names.append(f"QP N=1/{n}")
        elif "proposal" in strategy:
            split_text = strategy.split("_", 1)
            strategies_names.append(f"{split_text[0].title()}\n{split_text[1].replace('_', ' ').title()}")
        
    return strategies[:10], strategies_names[:10]

def _mean_std(values):
    if not values:
        return 0.0, 0.0

    return float(np.mean(values)), float(np.std(values))

def compute_metrics(parsed_results, cores, strategies, mode):
    packets_processed = []
    packets_processed_std = []
    packets_dropped = []
    packets_dropped_std = []
    packets_not_rx_by_os = []
    packets_not_rx_by_os_std = []
    packets_filtered_by_xdp = []
    packets_filtered_by_xdp_std = []
    found_attacks = []
    found_attacks_std = []

    if mode == "signatures":
        baseline_set = parsed_results["baseline"]["unique_signatures"]
    else:
        baseline_set = parsed_results["baseline"]["unique_alerts"]
        baseline_alerts_count = len(baseline_set)

    for strategy in strategies:
        strategy_runs = parsed_results[cores][strategy]
        processed_values = []
        dropped_values = []
        not_rx_values = []
        filtered_values = []
        found_values = []

        for data in strategy_runs:
            tx_packets = int(data["tx_packets"])
            if tx_packets <= 0:
                continue

            percentage_packets_processed = (int(data["packets_rx_by_suricata"]) - int(data["drops"])) / tx_packets * 100
            processed_values.append(percentage_packets_processed)

            percentage_packets_dropped = int(data["drops"]) / tx_packets * 100
            dropped_values.append(percentage_packets_dropped)

            percentage_packets_not_rx_by_os = (tx_packets - int(data["rx_packets"])) / tx_packets * 100
            not_rx_values.append(percentage_packets_not_rx_by_os)

            if "no_sampling" in strategy:
                filtered_values.append(0.0)
            else:
                percentage_packets_filtered_by_xdp = (int(data["rx_packets"]) - int(data["packets_rx_by_suricata"])) / tx_packets * 100
                filtered_values.append(percentage_packets_filtered_by_xdp)

            if mode == "signatures":
                non_baseline_set = set(data["unique_signatures"])
                found_values.append(float(len(non_baseline_set & baseline_set)))
            else:
                non_baseline_set = set(data["unique_alerts"])
                found_count = len(non_baseline_set & baseline_set)
                percentage_correct = (found_count / baseline_alerts_count * 100) if baseline_alerts_count > 0 else 0
                found_values.append(float(percentage_correct))

        mean_value, std_value = _mean_std(processed_values)
        packets_processed.append(mean_value)
        packets_processed_std.append(std_value)

        mean_value, std_value = _mean_std(dropped_values)
        packets_dropped.append(mean_value)
        packets_dropped_std.append(std_value)

        mean_value, std_value = _mean_std(not_rx_values)
        packets_not_rx_by_os.append(mean_value)
        packets_not_rx_by_os_std.append(std_value)

        mean_value, std_value = _mean_std(filtered_values)
        packets_filtered_by_xdp.append(mean_value)
        packets_filtered_by_xdp_std.append(std_value)

        mean_value, std_value = _mean_std(found_values)
        found_attacks.append(mean_value)
        found_attacks_std.append(std_value)

    return {
        "packets_processed": packets_processed,
        "packets_processed_std": packets_processed_std,
        "packets_dropped": packets_dropped,
        "packets_dropped_std": packets_dropped_std,
        "packets_not_rx_by_os": packets_not_rx_by_os,
        "packets_not_rx_by_os_std": packets_not_rx_by_os_std,
        "packets_filtered_by_xdp": packets_filtered_by_xdp,
        "packets_filtered_by_xdp_std": packets_filtered_by_xdp_std,
        "found_attacks": found_attacks,
        "found_attacks_std": found_attacks_std,
        "baseline_set": baseline_set
    }

def _plot_packets_processed_and_found(ax, ax2, x, metrics, strategies_names, cores, mode="signatures"):
    ax.bar(x, metrics["packets_processed"], yerr=metrics["packets_processed_std"], capsize=3, color="#59a14f", alpha=0.8, label='Packets Processed')
    ax.bar(x, metrics["packets_dropped"], bottom=metrics["packets_processed"], yerr=metrics["packets_dropped_std"], capsize=3, color="#FA5C06", alpha=0.8, label='Packets Dropped by Suricata')
    ax.bar(x, metrics["packets_filtered_by_xdp"], bottom=[i+j for i,j in zip(metrics["packets_processed"], metrics["packets_dropped"])], yerr=metrics["packets_filtered_by_xdp_std"], capsize=3, color="#6490E3", alpha=0.8, label='Packets Filtered by XDP')
    ax.bar(x, metrics["packets_not_rx_by_os"], bottom=[i+j+k for i,j,k in zip(metrics["packets_processed"], metrics["packets_dropped"], metrics["packets_filtered_by_xdp"])], yerr=metrics["packets_not_rx_by_os_std"], capsize=3, color="#F5ED03", alpha=0.8, label='Packets Not RX by OS')
    
    ax.set_ylabel('Packets (%)', color='black')
    ax.set_ylim(0, 105)
    ax.tick_params(axis='y', labelcolor='black')

    handles, labels = ax.get_legend_handles_labels()
    ax.legend(handles=handles[::-1], labels=labels[::-1], bbox_to_anchor=(1.05, 1), loc='upper left')

    ax2.errorbar(x, metrics["found_attacks"], yerr=metrics["found_attacks_std"], color='green', marker='o', linewidth=2, markersize=8, capsize=4)
    ax2.set_ylabel(f'Correct {mode.capitalize()} '+"%" if mode == "alerts" else "", color='green')
    if mode == "signatures":
        ax2.set_ylim(0, len(metrics["baseline_set"]) + 1)

    if mode == "signatures":
        ax2_y_ticks = set(metrics["found_attacks"]) | set([0])
        ax2.set_yticks(sorted(ax2_y_ticks))
        ax2.set_ylim(0, max(ax2_y_ticks)+2)
        ax.set_title(f'Cores: {cores}, Baseline Signatures: {len(metrics["baseline_set"])}')
    else:
        ax2.set_ylim(0, 105)
        ax.set_title(f'Cores: {cores}')

    ax2.tick_params(axis='y', labelcolor='green')

    ax.set_xticks(x)
    ax.set_xticklabels(strategies_names, rotation=50, ha='center')
    ax.grid(True, alpha=0.3, axis='y')
    
def plot_packets_processed_and_found(parsed_results, output_folder, mode="signatures"):
    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        fig, ax = plt.subplots(figsize=(12, 6))

        strategies, strategies_names = get_strategies_and_names(parsed_results, cores)
        x = np.arange(len(strategies))
        metrics = compute_metrics(parsed_results, cores, strategies, mode)

        ax2 = ax.twinx()
        final_output_folder = os.path.join(output_folder, cores+"_cores")
        os.makedirs(final_output_folder, exist_ok=True)
        if mode == "signatures":
            _plot_packets_processed_and_found(ax, ax2, x, metrics, strategies_names, cores, mode)
            output_path = os.path.join(final_output_folder, f'packets_and_signatures_{cores}_cores.png')
        else:
            _plot_packets_processed_and_found(ax, ax2, x, metrics, strategies_names, cores, mode)
            output_path = os.path.join(final_output_folder, f'packets_and_alerts_{cores}_cores.png')

        plt.tight_layout()
        plt.savefig(output_path)
        plt.close()



def _original_alerts_to_baseline(baseline_alerts, strategy_alerts):
    correct_alerts = 0
    missed_alerts = 0

    for flow, signatures in baseline_alerts.items():
        if flow in strategy_alerts:
            strategy_signatures = strategy_alerts[flow]
            for signature in signatures.keys():
                if signature in strategy_signatures:
                    difference = signatures[signature] - strategy_signatures[signature]
                    if difference > 0:
                        correct_alerts += strategy_signatures[signature]
                        missed_alerts += difference
                    else:
                        correct_alerts += signatures[signature]
                else:
                    missed_alerts += signatures[signature]
        else:
            for signature in signatures.keys():
                missed_alerts += signatures[signature]

    return correct_alerts, missed_alerts

def plot_alerts_vs_baseline(parsed_results, output_folder):
    baseline_alerts = parsed_results["baseline"].get("alerts", {})
    baseline_unique_alerts = parsed_results["baseline"].get("unique_alerts", set())
    baseline_unique_signatures = parsed_results["baseline"].get("unique_signatures", set())

    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        strategies, strategies_names = get_strategies_and_names(parsed_results, cores)
        x = np.arange(len(strategies))

        total_alerts_pct = []
        total_alerts_std = []
        unique_alerts_pct = []
        unique_alerts_std = []
        unique_signatures_pct = []
        unique_signatures_std = []

        for strategy in strategies:
            runs = parsed_results[cores][strategy]
            total_values = []
            unique_alert_values = []
            unique_signature_values = []

            for data in runs:
                correct_alerts, missed_alerts = _original_alerts_to_baseline(baseline_alerts, data.get("alerts", {}))
                total_alerts_vs_baseline = (correct_alerts / (correct_alerts + missed_alerts)) * 100 if (correct_alerts + missed_alerts) > 0 else 0
                total_values.append(total_alerts_vs_baseline)

                strategy_unique_alerts = set(data.get("unique_alerts", set()))
                correct_unique_alerts = len(strategy_unique_alerts & baseline_unique_alerts)
                unique_alerts_vs_baseline = (correct_unique_alerts / len(baseline_unique_alerts) * 100) if baseline_unique_alerts else 0
                unique_alert_values.append(unique_alerts_vs_baseline)

                strategy_unique_signatures = set(data.get("unique_signatures", set()))
                correct_unique_signatures = len(strategy_unique_signatures & baseline_unique_signatures)
                unique_signatures_vs_baseline = (correct_unique_signatures / len(baseline_unique_signatures) * 100) if baseline_unique_signatures else 0
                unique_signature_values.append(unique_signatures_vs_baseline)

            mean_value, std_value = _mean_std(total_values)
            total_alerts_pct.append(mean_value)
            total_alerts_std.append(std_value)

            mean_value, std_value = _mean_std(unique_alert_values)
            unique_alerts_pct.append(mean_value)
            unique_alerts_std.append(std_value)

            mean_value, std_value = _mean_std(unique_signature_values)
            unique_signatures_pct.append(mean_value)
            unique_signatures_std.append(std_value)

        fig, ax = plt.subplots(figsize=(12, 6))
        ax.errorbar(x, total_alerts_pct, yerr=total_alerts_std, marker="o", linewidth=2.2, color="#e15759", capsize=4, label="Total Alerts (%)")
        ax.errorbar(x, unique_alerts_pct, yerr=unique_alerts_std, marker="s", linewidth=2.2, color="#4e79a7", capsize=4, label="Unique Alerts (%)")
        ax.errorbar(x, unique_signatures_pct, yerr=unique_signatures_std, marker="^", linewidth=2.2, color="#59a14f", capsize=4, label="Unique Signatures (%)")

        ax.set_xlabel("Strategies")
        ax.set_ylabel("Compared to Baseline (%)")
        ax.set_title(f"Alert Metrics vs Baseline - Cores: {cores}")
        ax.set_xticks(x)
        ax.set_xticklabels(strategies_names, rotation=50, ha="center")
        ax.grid(True, axis="y", alpha=0.3)
        ax.legend()

        plt.tight_layout()
        final_output_folder = os.path.join(output_folder, cores+"_cores")
        os.makedirs(final_output_folder, exist_ok=True)
        output_path = os.path.join(final_output_folder, f"alerts_comparison_vs_baseline_{cores}_cores.png")
        plt.savefig(output_path)
        plt.close()

def plot_cpu_usage(parsed_results, output_folder):
    # Colors for strategy types
    strategy_colors = {
        "no_sampling": "royalblue",
        "flow_packet_sample": "wheat",
        "queue_packet_sample": "#59a14f",
        "proposal": "firebrick"
    }
    # Markers to differentiate configurations within the same strategy type
    markers = ["o", "s", "^", "D", "v", "*", "x", "p", "h"]
    
    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        subset_df = parsed_results[cores]
        # For each strategy, plot the timeline of avg CPU usage per second
        _, ax = plt.subplots(figsize=(12, 6))
        
        # Track marker index per strategy type
        strategy_marker_idx = {}
        stategies, strategies_names = get_strategies_and_names(parsed_results,cores)
        for idx, strategy in enumerate(stategies):
            runs = subset_df[strategy]
            # Collect all runs' cpu_usage lists
            cpu_usages_all_runs = [run['cpu_usage'] for run in runs if run['cpu_usage']]
            if not cpu_usages_all_runs:
                continue
            min_len = min(len(run) for run in cpu_usages_all_runs)
            avg_cpu_usage_per_second = [
                np.mean([run[i] for run in cpu_usages_all_runs]) for i in range(min_len)
            ]
            
            # Determine strategy type and get color
            if "no_sampling" in strategy:
                strategy_type = "no_sampling"
            elif "flow_packet_sample" in strategy:
                strategy_type = "flow_packet_sample"
            elif "queue_packet_sample" in strategy:
                strategy_type = "queue_packet_sample"
            elif "proposal" in strategy:
                strategy_type = "proposal"
            else:
                strategy_type = strategy
            
            color = strategy_colors.get(strategy_type, "gray")
            
            # Get marker for this configuration
            if strategy_type not in strategy_marker_idx:
                strategy_marker_idx[strategy_type] = 0
                
            marker_idx = strategy_marker_idx[strategy_type]
            marker = markers[marker_idx % len(markers)]
            strategy_marker_idx[strategy_type] += 1
            
            ax.plot(avg_cpu_usage_per_second, label=strategies_names[idx], 
                    color=color, marker=marker, markevery=max(1, len(avg_cpu_usage_per_second)//10))

        ax.set_ylim(0, 105)
        ax.set_xlabel('Time (s)')
        ax.set_ylabel('Avg. CPU Usage (%)')
        ax.set_title(f'CPU Usage Timeline - Cores: {cores}')
        ax.legend()
        plt.tight_layout()
        final_output_folder = os.path.join(output_folder, cores+"_cores")
        os.makedirs(final_output_folder, exist_ok=True)
        output_path = os.path.join(final_output_folder, f'cpu_usage_timeline_{cores}_cores.png')
        plt.savefig(output_path)
        plt.close()

def plot_heatmap_sampling(parsed_results, output_folder, sampling_type):
    baseline_signatures = set(parsed_results["baseline"]["unique_signatures"])
    baseline_alerts = set(parsed_results["baseline"]["unique_alerts"])
    flow_strategy_pattern = re.compile(r"flow_packet_sample_(\d+(?:\.\d+)?)_(\d+(?:\.\d+)?)$")
    proposal_strategy_pattern = re.compile(r"proposal_(\d+(?:\.\d+)?)_(\d+(?:\.\d+)?)$")

    if sampling_type not in {"flow_sampling", "proposal"}:
        raise ValueError("sampling_type must be 'flow_sampling' or 'proposal'")

    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        flow_points = []
        for strategy in parsed_results[cores].keys():
            if sampling_type == "flow_sampling":
                match = flow_strategy_pattern.search(strategy)
                if not match:
                    continue

                n_value = float(match.group(1))
                t_value = float(match.group(2))
            else:
                match = proposal_strategy_pattern.search(strategy)
                if not match:
                    continue

                # Proposal is encoded as proposal_N_T; plot remains N vs T.
                n_value = float(match.group(1))
                t_value = float(match.group(2))


            flow_points.append((strategy, n_value, t_value))

        if not flow_points:
            continue

        n_values = sorted({item[1] for item in flow_points})
        t_values = sorted({item[2] for item in flow_points})
        n_index = {value: idx for idx, value in enumerate(n_values)}
        t_index = {value: idx for idx, value in enumerate(t_values)}

        sig_matrix = np.full((len(n_values), len(t_values)), np.nan)
        alert_matrix = np.full((len(n_values), len(t_values)), np.nan)
        drops_matrix = np.full((len(n_values), len(t_values)), np.nan)
        xdp_rx_pct_matrix = np.full((len(n_values), len(t_values)), np.nan)

        for strategy, n_value, t_value in flow_points:
            runs = parsed_results[cores][strategy]
            sig_values = []
            alert_values = []
            drops_values = []
            xdp_rx_values = []

            for data in runs:
                non_baseline_sigs = set(data["unique_signatures"])
                non_baseline_alerts = set(data["unique_alerts"])
                tx_packets = int(data["tx_packets"])

                sig_pct = len(non_baseline_sigs & baseline_signatures) / len(baseline_signatures) * 100 if baseline_signatures else 0
                alert_pct = len(non_baseline_alerts & baseline_alerts) / len(baseline_alerts) * 100 if baseline_alerts else 0
                drops_count = int(data["drops"])
                xdp_rx_pct = (int(data["rx_packets"]) / tx_packets * 100) if tx_packets > 0 else 0

                sig_values.append(sig_pct)
                alert_values.append(alert_pct)
                drops_values.append(drops_count)
                xdp_rx_values.append(xdp_rx_pct)

            row = n_index[n_value]
            col = t_index[t_value]
            sig_matrix[row, col] = np.mean(sig_values) if sig_values else np.nan
            alert_matrix[row, col] = np.mean(alert_values) if alert_values else np.nan
            drops_matrix[row, col] = np.mean(drops_values) if drops_values else np.nan
            xdp_rx_pct_matrix[row, col] = np.mean(xdp_rx_values) if xdp_rx_values else np.nan

        for matrix, title, filename_prefix, cmap, vmin, vmax, is_percentage in [
            (sig_matrix, "Correct Signatures (%)", "signatures", "RdYlGn", 0, 100, True),
            (alert_matrix, "Correct Alerts (%)", "alerts", "RdYlGn", 0, 100, True),
            (drops_matrix, "Packets Dropped by Suricata", "drops", "RdYlGn_r", None, None, False),
            (xdp_rx_pct_matrix, "Packets RX by XDP / TX (%)", "xdp_rx_pct", "RdYlGn", 0, 100, True)
        ]:
            fig, ax = plt.subplots(
                figsize=(max(8, len(t_values) * 2.2), max(4.5, len(n_values) * 1.8))
            )

            im = ax.imshow(matrix, cmap=cmap, vmin=vmin, vmax=vmax, aspect="auto")
            plt.colorbar(im, ax=ax, label=title)

            ax.set_xticks(np.arange(len(t_values)))
            ax.set_xticklabels([f"{t:g}" for t in t_values], fontsize=12)
            ax.set_yticks(np.arange(len(n_values)))
            ax.set_yticklabels([f"{n:g}" for n in n_values], fontsize=12)
            ax.set_xlabel("T (s)", fontsize=12)
            ax.set_ylabel("N", fontsize=12)
            ax.set_title(title, fontsize=12)

            ax.set_xticks(np.arange(-0.5, len(t_values), 1), minor=True)
            ax.set_yticks(np.arange(-0.5, len(n_values), 1), minor=True)
            ax.grid(which="minor", color="white", linestyle="-", linewidth=1.5)
            ax.tick_params(which="minor", bottom=False, left=False)

            for i in range(len(n_values)):
                for j in range(len(t_values)):
                    val = matrix[i, j]
                    if not np.isnan(val):
                        label = f"{val:.1f}%" if is_percentage else f"{int(val):,}"
                        ax.text(j, i, label, ha="center", va="center", color="black", fontsize=12)

            plot_title = "Flow Sampling" if sampling_type == "flow_sampling" else "Proposal"
            plt.suptitle(f"{plot_title} Detection Performance - Cores: {cores}", fontsize=14)
            plt.tight_layout()

            output_path = os.path.join(output_folder, f"heatmap_{sampling_type}_{filename_prefix}_{cores}_cores.png")
            plt.savefig(output_path)
            plt.close()


def main():
    parser = argparse.ArgumentParser(description='Process input and output folders')
    parser.add_argument('-i', '--input_folder', type=str, help='Path to input folder', required=True)
    parser.add_argument('-o', '--output_folder', type=str, help='Path to output folder', required=True)
    parser.add_argument('-r', '--refresh', choices=['no', 'partial', 'full'], default='no', help='Whether to refresh the intermediate file by parsing the folders again')
    
    args = parser.parse_args()

    if not os.path.exists(args.output_folder):
        os.makedirs(args.output_folder, exist_ok=True)

    proposal_missed_alerts = None
    intermediate_file = os.path.join(args.output_folder, "parsed_results.json")
    if os.path.exists(intermediate_file) and args.refresh == "no":
        print("Reading parsed results from intermediate file...")
        parsed_results = read_from_intermediate_file(args.output_folder)
    elif os.path.exists(intermediate_file) and args.refresh == "partial":
        print("Reading parsed results from intermediate file (partial refresh)...")
        parsed_results = read_from_intermediate_file(args.output_folder)
        folders_to_skip_by_core, folders_to_skip_paths = build_folders_to_skip(args.input_folder, parsed_results)

        print(f"Folders to skip: {len(folders_to_skip_paths)}")
        for folder_path in folders_to_skip_paths:
            print(f"  - {folder_path}")

        parsed_results, proposal_missed_alerts = parse_folders(
            args.input_folder,
            parsed_results=parsed_results,
            folders_to_skip=folders_to_skip_by_core,
            parse_baseline=False
        )
        save_to_intermediate_file(parsed_results, args.output_folder)
    else:
        print("Parsing folders and saving results to intermediate file...")
        parsed_results, proposal_missed_alerts = parse_folders(args.input_folder)
        save_to_intermediate_file(parsed_results, args.output_folder)

    # plot_packets_processed_and_found(parsed_results, args.output_folder, mode="signatures")
    # plot_packets_processed_and_found(parsed_results,  args.output_folder, mode="alerts")
    # plot_alerts_vs_baseline(parsed_results, args.output_folder)
    # plot_cpu_usage(parsed_results, args.output_folder)
    plot_heatmap_sampling(parsed_results, args.output_folder, "flow_sampling")
    plot_heatmap_sampling(parsed_results, args.output_folder, "proposal")

    if proposal_missed_alerts:
        for strategy, missed_alerts in proposal_missed_alerts.items():
            with open(os.path.join(args.output_folder, strategy+"_missed_alerts"), 'w') as f:
                for alert in sorted(missed_alerts):
                    f.write(alert + "\n")

    alerts_appearing_after_others = 0
    for flow_key, signatures in parsed_results["baseline"]["alerts"].items():
        alerts_appearing_after_others += len(signatures) - 1

    print(f"Flows with alerts: {len(parsed_results['baseline']['alerts'])}")
    print(f"Total unique alerts in baseline: {len(parsed_results['baseline']['unique_alerts'])}")
    print(f"Unique alerts appearing after others: {alerts_appearing_after_others}")
        


if __name__ == '__main__':
    main()