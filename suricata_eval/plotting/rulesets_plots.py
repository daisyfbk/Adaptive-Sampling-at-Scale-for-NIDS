import argparse
import os
import re

import pandas as pd
import numpy as np
import json
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import matplotlib.lines as mlines


def parse_files(path):
    alerts = 0
    suricata_packets = 0
    cpu_usage_list = []

    suricata_log_path = os.path.join(path, "suricata.log")
    if os.path.exists(suricata_log_path):
        with open(suricata_log_path, 'r') as f:
            for line in f:
                if "counters: Alerts:" in line:
                    alerts = re.search(r'Alerts:\s*(\d+)', line)
                    if alerts:
                        alerts = int(alerts.group(1))

                if "packets:" in line and "drops:" in line:
                    packets = re.search(r'packets:\s*(\d+)', line)
                    drops = re.search(r'drops:\s*(\d+)', line)
                    if packets and drops:
                        suricata_packets = int(packets.group(1))
                        dropped_packets = int(drops.group(1))

    trex_log_path = os.path.join(path, "trex.log")
    if os.path.exists(trex_log_path):
        with open(trex_log_path, 'r') as f:
            try:
                data = json.load(f)
                packets_sent = data["opackets"]
            except json.JSONDecodeError:
                packets_sent = 0

    # Average usage of monitored cores for a timestamp
    cpu_usage_path = os.path.join(path, "cpu_usage.log")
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
                            total_usage_per_timestamp +=usage
                        cpu_usage_list.append(total_usage_per_timestamp / len(data_dict["cpu-load"]))
            except json.JSONDecodeError:
                cpu_usage_list = []

    return (packets_sent, suricata_packets, dropped_packets, alerts, cpu_usage_list)

def parse_folders(input_folder):
    parsed_results = {}
    for cores in os.listdir(input_folder):
        cores_path = os.path.join(input_folder, cores)
        num_of_cores = cores.split("_")[0]

        if os.path.isdir(cores_path):
            for rate in os.listdir(cores_path):
                rate_path = os.path.join(cores_path, rate)
                rate_value = rate.split("_")[0]

                if os.path.isdir(rate_path):
                    for strategy in os.listdir(rate_path):
                        strategy_path = os.path.join(rate_path, strategy)
                        key = f"{num_of_cores}_{strategy}"
                        if key not in parsed_results:
                            parsed_results[key] = {}

                        if os.path.isdir(strategy_path):
                            for ruleset in os.listdir(strategy_path):
                                ruleset_path = os.path.join(strategy_path, ruleset)

                                if os.path.isdir(ruleset_path):
                                    if ruleset not in parsed_results[key]:
                                        parsed_results[key][ruleset] = {}

                                    parsed_results[key][ruleset][rate_value] = {"packets_sent": [], 
                                                "suricata_packets": [], 
                                                "dropped_packets": [], 
                                                "alerts": [], 
                                                "cpu_usage": []}
                                    for loop_folder in os.listdir(ruleset_path):
                                        metrics = parse_files(os.path.join(ruleset_path, loop_folder))

                                        parsed_results[key][ruleset][rate_value]["packets_sent"].append(metrics[0])
                                        parsed_results[key][ruleset][rate_value]["suricata_packets"].append(metrics[1])   
                                        parsed_results[key][ruleset][rate_value]["dropped_packets"].append(metrics[2])
                                        parsed_results[key][ruleset][rate_value]["alerts"].append(metrics[3])
                                        parsed_results[key][ruleset][rate_value]["cpu_usage"].append(metrics[4])

    return parsed_results


udp_rulesets_name_map = {"udp": "UDP Full", "udp_subset_50%": "UDP 50%", "udp_subset_10%": "UDP 10%"}
tcp_rulesets_name_map = {"tcp": "TCP Full", "tcp_subset_50%": "TCP 50%", "tcp_subset_10%": "TCP 10%"}


def plot_packets_not_inspected(plot_data, output_folder):    
    for key in plot_data["key"].unique():
        subset_df = plot_data[plot_data["key"] == key]
        
        fig, ax = plt.subplots(figsize=(12, 6))
        rulesets = sorted(subset_df["ruleset"].unique())
        rates_sorted = sorted(subset_df["rate"].unique(), key=lambda x: int(x))
        
        colors = dict(zip(rulesets, ["royalblue", "darkorange", "darkgreen"]))
        markers = dict(zip(rulesets, ["o", "*", "x"]))
        
        # Sort rulesets by the order in rulesets_name_map
        rulesets_ordered = [r for r in udp_rulesets_name_map.keys() if r in rulesets]
        
        for ruleset in rulesets_ordered:
            ruleset_data = subset_df[subset_df["ruleset"] == ruleset]
            
            not_inspected_means = []
            not_inspected_stds = []
            
            for rate in rates_sorted:
                rate_data = ruleset_data[ruleset_data["rate"] == rate]
                
                if len(rate_data) > 0:
                    row = rate_data.iloc[0]
                    sent = row["packets_sent"]
                    received = row["suricata_packets"]
                    dropped = row["dropped_packets"]
                    
                    not_received = [(sent[i] - received[i]) / sent[i] * 100 if sent[i] > 0 else 0 for i in range(len(sent))]
                    dropped_percent = [(dropped[i] / sent[i]) * 100 if sent[i] > 0 else 0 for i in range(len(sent))]
                    not_inspected = [not_received[i] + dropped_percent[i] for i in range(len(not_received))]
                    
                    not_inspected_means.append(np.mean(not_inspected))
                    not_inspected_stds.append(np.std(not_inspected))
            
            ax.plot(rates_sorted, not_inspected_means, color=colors[ruleset], marker=markers[ruleset], markersize=8, label=udp_rulesets_name_map[ruleset], linestyle='-')
        
        ax.set_xlabel("Rate (Gbps)")
        ax.set_ylabel("Packets Not Inspected (%)")
        cores = key.split("_")[0]
        strategy = key.split("_", 1)[1]
        ax.set_title(f"Packets Not Inspected -- {cores} Cores, {strategy.upper()}")
        ax.legend(loc='best', handleheight=1.5)
        
        plt.tight_layout()
        
        if output_folder:
            plt.savefig(os.path.join(output_folder, f"{key}_packets_metrics.png"))
        plt.close()

def plot_cpu_usage(plot_data, output_folder):
    colors = {"100":"firebrick",  "75":"darkgreen", "50":"darkorange", "25":"royalblue"}

    for key in plot_data["key"].unique():
        subset_df = plot_data[plot_data["key"] == key]

        rulesets = sorted(subset_df["ruleset"].unique(), reverse=True)
        rulesets_ordered = [r for r in udp_rulesets_name_map.keys() if r in rulesets]
        markers = dict(zip(rulesets_ordered, ["o", "*", "x"]))

        fig, ax = plt.subplots(figsize=(12, 6))        
        for rate_idx, rate in enumerate(sorted(subset_df["rate"].unique(), key=lambda x: int(x))):
            rate_data = subset_df[subset_df["rate"] == rate]
            rate_data = rate_data.sort_values("ruleset")
            
            for _, row in rate_data.iterrows():
                ruleset = row["ruleset"]
                cpu_usages_all_runs = row["cpu_usage"]
                
                # Average across the 5 runs for each of the 80 periods
                num_periods = len(cpu_usages_all_runs[0]) if cpu_usages_all_runs else 0
                cpu_means_per_period = []
                
                for period_idx in range(num_periods):
                    period_values = [run[period_idx] for run in cpu_usages_all_runs if period_idx < len(run)]
                    cpu_means_per_period.append(np.mean(period_values))

                ax.plot(cpu_means_per_period, marker=markers[ruleset],markersize=5, color=colors[rate], linestyle='-')
        
        ax.set_xlabel("Monitoring Interval (s)")
        ax.set_ylabel("CPU Usage (%)")
        cores = key.split("_")[0]
        strategy = key.split("_", 1)[1]
        ax.set_title(f"CPU Usage -- {cores} Cores, {strategy.upper()}")

        marker_legend_patches = [ mlines.Line2D([], [], color='gray', marker=marker, linestyle='None', markersize=10) for ruleset, marker in markers.items()]
        marker_legend_labels = [f"{udp_rulesets_name_map[ruleset]}" for ruleset in markers.keys()]
        leg1 = ax.legend(bbox_to_anchor=(1, 0.79), handles=marker_legend_patches, labels=marker_legend_labels, loc='upper right', handleheight=1.5)
        ax.add_artist(leg1)

        color_legend_patches = [mlines.Line2D([0], [0], color=color) for rate, color in colors.items()]
        color_legend_labels = [f"{rate} Gbps" for rate in colors.keys()]
        ax.legend(handles=color_legend_patches, labels=color_legend_labels, loc='upper right', handleheight=1.5)
        
        plt.tight_layout()
        plt.ylim(0, 100)
        
        if output_folder:
            plt.savefig(os.path.join(output_folder, f"{key}_cpu_usage.png"))
        plt.close()


def parse_results(input_folder, output_folder):
    if output_folder and not os.path.exists(output_folder):
        os.makedirs(output_folder)

    parsed_data = parse_folders(input_folder)
    to_df_list = []
    columns = ["key", "ruleset", "rate", "packets_sent", "suricata_packets", "dropped_packets", "alerts",  "cpu_usage"]
    for key, data in parsed_data.items():
        for ruleset, ruleset_data in data.items():
            for rate, metrics in ruleset_data.items():
                to_df_list.append((key, ruleset, rate, metrics["packets_sent"], metrics["suricata_packets"], metrics["dropped_packets"],  metrics["alerts"],  metrics["cpu_usage"]))
    plot_data = pd.DataFrame(to_df_list, columns=columns)
    plot_cpu_usage(plot_data, output_folder)
    plot_packets_not_inspected(plot_data, output_folder)

def main():
    parser = argparse.ArgumentParser(description='Process input and output folders')
    parser.add_argument('-i', '--input_folder', type=str, help='Path to input folder', required=True)
    parser.add_argument('-o','--output_folder', type=str, help='Path to output folder', required=True)
    
    args = parser.parse_args()
    
    print(f"Input folder: {args.input_folder}")
    print(f"Output folder: {args.output_folder}")

    parse_results(args.input_folder, args.output_folder)

if __name__ == '__main__':
    main()