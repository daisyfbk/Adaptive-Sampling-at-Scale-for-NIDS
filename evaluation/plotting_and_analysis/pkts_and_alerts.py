import argparse
import os
import json
import re
import matplotlib.pyplot as plt
import numpy as np
import scipy.stats as stats

def prase_suricata_stats_log(path, name="stats.log"):
    total_alerts = 0
    total_packets = 0    
    total_drops = 0

    stats_log_path = os.path.join(path, name)
    if os.path.exists(stats_log_path):
        with open(stats_log_path, 'r') as f:
            lines = f.readlines()
            for line in reversed(lines):
                if "detect.alert" in line:
                    alerts_match = re.search(r'(\d+)$', line) # Search numbers
                    if alerts_match:
                        total_alerts = int(alerts_match.group(1))

                if "capture.kernel_drops" in line:
                    drops_match = re.search(r'(\d+)$', line)
                    if drops_match:
                        total_drops = int(drops_match.group(1))
                    
                if "capture.kernel_packets" in line:
                    total_processed_match = re.search(r'(\d+)$', line)
                    if total_processed_match:
                        total_packets = int(total_processed_match.group(1))

                    break
    
    return total_packets, total_drops, total_alerts

def parse_eve_json(path, name="eve.json"):
    eve_file = os.path.join(path, name)

    alerts_already_seen = {}
    unique_alerts = set()
    unique_signatures = set()
    if os.path.exists(eve_file):
        with open(eve_file, 'r') as f:
            for line in f.readlines():
                parsed_line = json.loads(line)
                if parsed_line.get("event_type") == "alert":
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

    return alerts_already_seen, unique_alerts, unique_signatures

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
        
        packets, drops, alerts_count = prase_suricata_stats_log(baseline_folder)
        alerts_already_seen, unique_alerts, unique_signatures = parse_eve_json(baseline_folder)

        result_loop = {
            "strategy": strategy,
            "packets": packets,
            "alerts_count": alerts_count,
            "alerts": alerts_already_seen,
            "unique_alerts": unique_alerts,
            "unique_signatures": unique_signatures
        }

        print("Baseline - Packets:", packets, "Alerts:", alerts_count, "Unique Alerts:", len(unique_alerts), "Unique Signatures:", len(unique_signatures))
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
                
                if "no_sampling" not in strategy:
                    rx_packets = parse_xdp_log(final_folder_path)
                else:
                    rx_packets = parse_rx_log(final_folder_path) # By default, the rx packets is the amount reported by the monitoring script
                packets, drops, alerts_count = prase_suricata_stats_log(final_folder_path)
                alerts_already_seen, unique_alerts, unique_signatures = parse_eve_json(final_folder_path)
                cpu_usage_list = parse_cpu_usage_log(final_folder_path)

                result_loop = {
                    "strategy": strategy,
                    "tx_packets": total_tx_packets,
                    "rx_packets": rx_packets,
                    "packets_filtered_by_xdp": rx_packets - packets, # Packets rx by XDP/monitor minus the packet seen by suricata
                    "packets_rx_by_suricata": packets,
                    "drops": drops,
                    "alerts_count": alerts_count,
                    "alerts": alerts_already_seen,
                    "unique_alerts": unique_alerts,
                    "unique_signatures": unique_signatures,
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
    return parsed_results



def serialize_sets(obj):
    if isinstance(obj, set):
        return {"__type__": "set", "items": sorted(obj)}

    return obj

def save_json_results(parsed_results, output_folder):
    output_path = os.path.join(output_folder, "parsed_results.json")
    with open(output_path, 'w') as f:
        json.dump(parsed_results, f, indent=4, default=serialize_sets)

def deserialize_sets(obj):
    if isinstance(obj, dict) and obj.get("__type__") == "set":
        return set(obj.get("items", []))

    return obj




def get_strategies_and_names(parsed_results, cores):
    strategies = sorted(
        parsed_results[cores].keys(),
        key=lambda s: (
            0 if s == "no_sampling" else
            1 if "queue_packet_sample_2" in s else
            2 if "queue_packet_sample_20" in s else
            3 if "flow_packet_sample_1000_" in s else
            4 if "flow_packet_sample_500_" in s else
            5 if "flow_packet_sample_50_" in s else
            6 if "flow_packet_sample_25_" in s else
            7 if "flow_packet_sample_10_" in s else
            8 if "proposal_70.0_250" in s else 9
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
            # strategies_names.append(f"{split_text[0].title()}\n{split_text[1].replace('_', ' ').title()}")
            strategies_names.append("Proposal")
        
    return strategies[:14], strategies_names[:14]

def __mean_std(values):
    if not values:
        return 0.0, 0.0

    return float(np.mean(values)), float(np.std(values))

def compute_metrics(parsed_results, cores, strategies):
    baseline_signatures = parsed_results["baseline"]["unique_signatures"]
    baseline_alerts = parsed_results["baseline"]["unique_alerts"]

    packets_processed, packets_processed_std = [], []
    packets_dropped, packets_dropped_std = [], []
    packets_not_rx_by_os, packets_not_rx_by_os_std = [], []
    packets_filtered_by_xdp, packets_filtered_by_xdp_std = [], []
    found_signatures = []
    found_alerts, found_alerts_std = [], []

    for strategy in strategies:
        _packets_processed = []
        _packets_dropped = []
        _packets_not_rx_by_os = []
        _packets_filtered_by_xdp = []
        _found_signatures = []
        _found_alerts = []

        for run_data in parsed_results[cores][strategy]:
            tx_packets = int(run_data["tx_packets"])
            if tx_packets <= 0:
                continue

            percentage_packets_processed = (int(run_data["packets_rx_by_suricata"]) - int(run_data["drops"])) / tx_packets * 100
            _packets_processed.append(percentage_packets_processed)

            percentage_packets_dropped = int(run_data["drops"]) / tx_packets * 100
            _packets_dropped.append(percentage_packets_dropped)

            percentage_packets_not_rx_by_os = (tx_packets - int(run_data["rx_packets"])) / tx_packets * 100
            _packets_not_rx_by_os.append(percentage_packets_not_rx_by_os)

            if "no_sampling" in strategy:
                _packets_filtered_by_xdp.append(0.0)
            else:
                percentage_packets_filtered_by_xdp = (int(run_data["rx_packets"]) - int(run_data["packets_rx_by_suricata"])) / tx_packets * 100
                _packets_filtered_by_xdp.append(percentage_packets_filtered_by_xdp)

            _found_signatures.append(int(len(run_data["unique_signatures"] & baseline_signatures)))
            found_alerts_percentage = float(len(run_data["unique_alerts"] & baseline_alerts) / len(baseline_alerts) * 100) if baseline_alerts else 0
            _found_alerts.append(found_alerts_percentage)

        mean_value, std_value = __mean_std(_packets_processed)
        packets_processed.append(mean_value)
        packets_processed_std.append(std_value)

        mean_value, std_value = __mean_std(_packets_dropped)
        packets_dropped.append(mean_value)
        packets_dropped_std.append(std_value)

        mean_value, std_value = __mean_std(_packets_not_rx_by_os)
        packets_not_rx_by_os.append(mean_value)
        packets_not_rx_by_os_std.append(std_value)

        mean_value, std_value = __mean_std(_packets_filtered_by_xdp)
        packets_filtered_by_xdp.append(mean_value)
        packets_filtered_by_xdp_std.append(std_value)

        found_signatures.append(stats.mode(_found_signatures).mode if _found_signatures else 0)

        mean_value, std_value = __mean_std(_found_alerts)
        found_alerts.append(mean_value)
        found_alerts_std.append(std_value)

    return {
        "packets_processed": packets_processed,
        "packets_processed_std": packets_processed_std,
        "packets_dropped": packets_dropped,
        "packets_dropped_std": packets_dropped_std,
        "packets_not_rx_by_os": packets_not_rx_by_os,
        "packets_not_rx_by_os_std": packets_not_rx_by_os_std,
        "packets_filtered_by_xdp": packets_filtered_by_xdp,
        "packets_filtered_by_xdp_std": packets_filtered_by_xdp_std,
        "found_signatures": found_signatures,
        "found_alerts": found_alerts,
        "found_alerts_std": found_alerts_std,
        "max_baseline_signatures": len(baseline_signatures),
    }

def __mark_best_strategy(ax, x, metric, mode="signatures"):
    metric_array = np.asarray(metric, dtype=float)
    best_y = float(np.max(metric_array))
    best_indices = np.where(np.isclose(metric_array, best_y))[0]

    for idx, best_idx in enumerate(best_indices):
        best_x = x[best_idx]
        ax.scatter(best_x, best_y, s=140, facecolors='none', edgecolors='black', linewidths=1.5, zorder=6)
        
        ax.annotate(
            f"{best_y:g}" if mode == "signatures" else f"{best_y:.1f}%",
            xy=(best_x, best_y),
            xytext=(0, -20),
            textcoords="offset points",
            ha='center',
            fontsize=10,
            fontweight='bold',
        )

def __plot_packets_processed_and_found(ax, ax2, x, metrics, strategies_names, cores, mode="signatures"):
    ax.bar(x, metrics["packets_processed"], yerr=metrics["packets_processed_std"], capsize=3, color="#59a14f", alpha=0.8, label='Packets Processed')
    ax.bar(x, metrics["packets_dropped"], bottom=metrics["packets_processed"], yerr=metrics["packets_dropped_std"], capsize=3, color="#FA5C06", alpha=0.8, label='Packets Dropped by Suricata')
    ax.bar(x, metrics["packets_filtered_by_xdp"], bottom=[i+j for i,j in zip(metrics["packets_processed"], metrics["packets_dropped"])], yerr=metrics["packets_filtered_by_xdp_std"], capsize=3, color="#6490E3", alpha=0.8, label='Packets Filtered by XDP')
    ax.bar(x, metrics["packets_not_rx_by_os"], bottom=[i+j+k for i,j,k in zip(metrics["packets_processed"], metrics["packets_dropped"], metrics["packets_filtered_by_xdp"])], yerr=metrics["packets_not_rx_by_os_std"], capsize=3, color="#F5ED03", alpha=0.8, label='Packets Not RX by OS')
    
    ax.set_ylabel('Packets (%)', color='black')
    ax.set_ylim(0, 105)
    ax.tick_params(axis='y', labelcolor='black')

    handles, labels = ax.get_legend_handles_labels()
    ax.legend(handles=handles[::-1], labels=labels[::-1], bbox_to_anchor=(1.05, 1), loc='upper left')
    
    ax2.set_ylabel(f'Correct {mode.capitalize()} '+ ("%" if mode == "alerts" else ""), color='green')
    ax2.tick_params(axis='y', labelcolor='green')
    if mode == "signatures":
        ax2.plot(x, metrics["found_signatures"], color='green', marker='o', linewidth=2, markersize=8)
        ax2_y_ticks = set(metrics["found_signatures"]) | set([0])
        ax2.set_yticks(sorted(ax2_y_ticks))
        ax2.set_ylim(0, max(ax2_y_ticks)+2)

        if metrics["found_signatures"]:
            __mark_best_strategy(ax2, x, metrics["found_signatures"])
        ax.set_title(f'Cores: {cores}, Baseline Signatures: {metrics["max_baseline_signatures"]}')
    else:
        ax2.errorbar(x, metrics["found_alerts"], yerr=metrics["found_alerts_std"], color='green', marker='o', linewidth=2, markersize=8, capsize=4)
        ax2.set_ylim(0, 105)

        if metrics["found_alerts"]:
            __mark_best_strategy(ax2, x, metrics["found_alerts"], "alerts")

        ax.set_title(f'Cores: {cores}')

    ax.set_xticks(x)
    ax.set_xticklabels(strategies_names, rotation=50, ha='center')
    ax.grid(True, alpha=0.3, axis='y')
    
def plot_packets_processed_and_found(parsed_results, output_folder, mode="signatures"):
    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        _, ax = plt.subplots(figsize=(12, 6))

        strategies, strategies_names = get_strategies_and_names(parsed_results, cores)
        x = np.arange(len(strategies))
        metrics = compute_metrics(parsed_results, cores, strategies)
        ax2 = ax.twinx()
        final_output_folder = os.path.join(output_folder, cores+"_cores")
        os.makedirs(final_output_folder, exist_ok=True)
        if mode == "signatures":
            __plot_packets_processed_and_found(ax, ax2, x, metrics, strategies_names, cores, mode)
            output_path = os.path.join(final_output_folder, f'packets_and_signatures_{cores}_cores.png')
        else:
            __plot_packets_processed_and_found(ax, ax2, x, metrics, strategies_names, cores, mode)
            output_path = os.path.join(final_output_folder, f'packets_and_alerts_{cores}_cores.png')

        plt.tight_layout()
        plt.savefig(output_path)
        plt.close()


# Measure the number of correct and missed alerts compared to the baseline
def __original_alerts_to_baseline(baseline_alerts, strategy_alerts):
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

        total_alerts_pct, total_alerts_std = [], []
        unique_alerts_pct, unique_alerts_std = [], []
        unique_signatures_mode_pct = []

        for strategy in strategies:
            total_alerts, unique_alert_values, unique_signature_values = [], [], []

            for run_data in parsed_results[cores][strategy]:
                correct_alerts, missed_alerts = __original_alerts_to_baseline(baseline_alerts, run_data.get("alerts", {}))
                total_alerts_vs_baseline = (correct_alerts / (correct_alerts + missed_alerts)) * 100 if (correct_alerts + missed_alerts) > 0 else 0
                total_alerts.append(total_alerts_vs_baseline)

                correct_unique_alerts = len(run_data.get("unique_alerts", set()) & baseline_unique_alerts)
                unique_alerts_vs_baseline = (correct_unique_alerts / len(baseline_unique_alerts) * 100) if baseline_unique_alerts else 0
                unique_alert_values.append(unique_alerts_vs_baseline)

                correct_unique_signatures = len(run_data.get("unique_signatures", set()) & baseline_unique_signatures)
                unique_signature_values.append(correct_unique_signatures)

            mean_value, std_value = __mean_std(total_alerts)
            total_alerts_pct.append(mean_value)
            total_alerts_std.append(std_value)

            mean_value, std_value = __mean_std(unique_alert_values)
            unique_alerts_pct.append(mean_value)
            unique_alerts_std.append(std_value)

            mode_percentage = (stats.mode(unique_signature_values).mode / len(baseline_unique_signatures) * 100) if baseline_unique_signatures else 0
            unique_signatures_mode_pct.append(mode_percentage)

        _, ax = plt.subplots(figsize=(12, 6))
        ax.errorbar(x, total_alerts_pct, yerr=total_alerts_std, marker="o", linewidth=2.2, color="#e15759", capsize=4, label="Total Alerts (Mean)")
        ax.errorbar(x, unique_alerts_pct, yerr=unique_alerts_std, marker="s", linewidth=2.2, color="#4e79a7", capsize=4, label="Unique Alerts (Mean)")
        ax.plot(x, unique_signatures_mode_pct, marker="^", linewidth=2.2, color="#59a14f", label="Unique Signatures (Mode)")

        ax.set_xlabel("Strategies")
        ax.set_ylabel("Compared to Baseline (%)")
        ax.set_title(f"Alert Metrics vs Baseline - Cores: {cores}")
        ax.set_ylim(0, 105)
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
        __, ax = plt.subplots(figsize=(12, 6))
        
        # Track marker index per strategy type
        strategy_marker_idx = {}
        stategies, strategies_names = get_strategies_and_names(parsed_results,cores)
        for idx, strategy in enumerate(stategies):
            runs = subset_df[strategy]
            # Collect all runs' (multiple loops) cpu_usage lists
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

# Create matrices for signatures, alerts, and drops based on the configrations evalauted (N, T)
def __obtain_heatmap_matrix(parsed_results, cores, configurations, baseline_signatures, baseline_alerts):
    n_values = sorted({item[1] for item in configurations})
    t_values = sorted({item[2] for item in configurations})

    n_index = {value: idx for idx, value in enumerate(n_values)}
    t_index = {value: idx for idx, value in enumerate(t_values)}
    
    sig_matrix = np.full((len(n_values), len(t_values)), np.nan)
    alert_matrix = np.full((len(n_values), len(t_values)), np.nan)
    drops_matrix = np.full((len(n_values), len(t_values)), np.nan)

    for strategy, n_value, t_value in configurations:
        sig_values, alert_values, drops_values = [], [], []

        for run_data in parsed_results[cores][strategy]:
            alert_pct = len(run_data["unique_alerts"] & baseline_alerts) / len(baseline_alerts) * 100 if baseline_alerts else 0

            sig_values.append(len(run_data["unique_signatures"] & baseline_signatures))
            alert_values.append(alert_pct)
            drops_values.append(int(run_data["drops"]))

        row = n_index[n_value]
        col = t_index[t_value]
        sig_matrix[row, col] = stats.mode(sig_values).mode if sig_values else np.nan
        alert_matrix[row, col] = np.mean(alert_values) if alert_values else np.nan
        drops_matrix[row, col] = np.mean(drops_values) if drops_values else np.nan

    return sig_matrix, alert_matrix, drops_matrix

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

        configurations = []
        for strategy in parsed_results[cores].keys():
            if sampling_type == "flow_sampling":
                match = flow_strategy_pattern.search(strategy)
            elif sampling_type == "proposal":
                match = proposal_strategy_pattern.search(strategy)
            
            if not match:
                continue
            
            configurations.append((strategy, float(match.group(1)), float(match.group(2))))

        if not configurations:
            continue

        n_values = sorted({item[1] for item in configurations})
        t_values = sorted({item[2] for item in configurations})

        sig_matrix, alert_matrix, drops_matrix = __obtain_heatmap_matrix(parsed_results, cores, configurations, baseline_signatures, baseline_alerts)
        
        for matrix, title, filename_prefix, cmap, vmin, vmax, is_percentage in [
            (sig_matrix, "Correct Signatures", "signatures", "RdYlGn", 0, 37, False),
            (alert_matrix, "Correct Alerts (%)", "alerts", "RdYlGn", 0, 100, True),
            (drops_matrix, "Packets Dropped by Suricata", "drops", "RdYlGn_r", None, None, False),
        ]:
            _, ax = plt.subplots(
                figsize=(max(8, len(t_values) * 2.2), max(4.5, len(n_values) * 1.8))
            )

            im = ax.imshow(matrix, cmap=cmap, vmin=vmin, vmax=vmax, aspect="auto")
            plt.colorbar(im, ax=ax, label=title)

            ax.set_xticks(np.arange(len(t_values)))
            ax.set_xticklabels([f"{t:g}" for t in t_values], fontsize=12)
            ax.set_yticks(np.arange(len(n_values)))
            ax.set_yticklabels([f"{n:g}" for n in n_values], fontsize=12)
            ax.set_xlabel(f"R ({'s' if 'flow_sampling' in sampling_type else 'ms'})", fontsize=12)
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

            final_output_folder = os.path.join(output_folder, cores+"_cores")
            os.makedirs(final_output_folder, exist_ok=True)
            output_path = os.path.join(final_output_folder, f"heatmap_{sampling_type}_{filename_prefix}_{cores}_cores.png")
            plt.savefig(output_path)
            plt.close()


def main():
    parser = argparse.ArgumentParser(description='Process input and output folders')
    parser.add_argument('-i', '--input_folder', type=str, help='Path to input folder', required=True)
    parser.add_argument('-o', '--output_folder', type=str, help='Path to output folder', required=True)
    
    args = parser.parse_args()

    if not os.path.exists(args.output_folder):
        os.makedirs(args.output_folder, exist_ok=True)
   
    parsed_results = parse_folders(args.input_folder)
    save_json_results(parsed_results, args.output_folder)

    plot_packets_processed_and_found(parsed_results, args.output_folder, mode="signatures")
    plot_packets_processed_and_found(parsed_results,  args.output_folder, mode="alerts")
    plot_alerts_vs_baseline(parsed_results, args.output_folder)
    plot_cpu_usage(parsed_results, args.output_folder)
    plot_heatmap_sampling(parsed_results, args.output_folder, "flow_sampling")
    plot_heatmap_sampling(parsed_results, args.output_folder, "proposal")

    # alerts_appearing_after_others = 0
    # for flow_key, signatures in parsed_results["baseline"]["alerts"].items():
    #     alerts_appearing_after_others += len(signatures) - 1

    # print(f"Flows with alerts: {len(parsed_results['baseline']['alerts'])}")
    # print(f"Total unique alerts in baseline: {len(parsed_results['baseline']['unique_alerts'])}")
    # print(f"Unique alerts appearing after others: {alerts_appearing_after_others}")
        


if __name__ == '__main__':
    main()