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
                    for flows in os.listdir(rate_path):
                        flows_path = os.path.join(rate_path, flows)
                        flows_value = flows.split("_")[0]

                        if os.path.isdir(flows_path):
                            for strategy in os.listdir(flows_path):
                                strategy_path = os.path.join(flows_path, strategy)
                                key = f"{num_of_cores}_{strategy}"
                                if key not in parsed_results:
                                    parsed_results[key] = {}

                                if flows_value not in parsed_results[key]:
                                    parsed_results[key][flows_value] = {}

                                if os.path.isdir(strategy_path):
                                    for ruleset in os.listdir(strategy_path):
                                        ruleset_path = os.path.join(strategy_path, ruleset)

                                        if os.path.isdir(ruleset_path):
                                            parsed_results[key][flows_value][rate_value] = {"packets_sent": [], 
                                                                                            "suricata_packets": [], 
                                                                                            "dropped_packets": [], 
                                                                                            "alerts": [], 
                                                                                            "cpu_usage": []}
                                            for loop_folder in os.listdir(ruleset_path):
                                                metrics = parse_files(os.path.join(ruleset_path, loop_folder))

                                                parsed_results[key][flows_value][rate_value]["packets_sent"].append(metrics[0])
                                                parsed_results[key][flows_value][rate_value]["suricata_packets"].append(metrics[1])   
                                                parsed_results[key][flows_value][rate_value]["dropped_packets"].append(metrics[2])
                                                parsed_results[key][flows_value][rate_value]["alerts"].append(metrics[3])
                                                parsed_results[key][flows_value][rate_value]["cpu_usage"].append(metrics[4])

    return parsed_results

def plot_stacked_packets_metrics(plot_data, output_folder):
    hatches = {"25": "+", "50": "o", "75": "//", "100": "\\\\"}
    color_by_type = {"Dropped": "royalblue", "Not Received": "darkorange", }
    for key in plot_data["key"].unique():
        subset_df = plot_data[plot_data["key"] == key]
        
        fig, ax = plt.subplots(figsize=(12, 6))
        
        flows_values = sorted(subset_df["flows"].unique())
        x = np.arange(len(flows_values))
        width = 0.15
        
        for idx, rate in enumerate(sorted(subset_df["rate"].unique(), key=lambda x: int(x))):
            rate_data = subset_df[subset_df["rate"] == rate]
            rate_data = rate_data.sort_values("flows")
            
            not_received_means = []
            not_received_stds = []
            dropped_means = []
            dropped_stds = []
            
            for _, row in rate_data.iterrows():
                sent = row["packets_sent"]
                received = row["suricata_packets"]
                dropped = row["dropped_packets"]
                
                not_received = [(sent[i] - received[i]) / sent[i] * 100 if sent[i] > 0 else 0 for i in range(len(sent))]
                not_received_means.append(np.mean(not_received))
                not_received_stds.append(np.std(not_received))
                dropped_percent = [(dropped[i] / sent[i]) * 100 if sent[i] > 0 else 0 for i in range(len(sent))]
                dropped_means.append(np.mean(dropped_percent))
                dropped_stds.append(np.std(dropped_percent))
            x_pos = x + (idx - len(subset_df["rate"].unique())/2 + 0.5) * width

            ax.bar(x_pos, not_received_means, width, yerr=not_received_stds, capsize=3, alpha=0.8, color=color_by_type["Not Received"], hatch=hatches[rate])
            ax.bar(x_pos, dropped_means, width, bottom=not_received_means, yerr=dropped_stds, capsize=3, alpha=0.8, color=color_by_type["Dropped"], hatch=hatches[rate])
        
        ax.set_ylim(0, 101)
        ax.set_xlabel("Number of Flows")
        ax.set_ylabel("Packets (%)")
        cores = key.split("_")[0]
        strategy = key.split("_", 1)[1]
        ax.set_title(f"Packets Not Received or Dropped -- {cores} Cores, {strategy.upper()}")
        ax.set_xticks(x)
        ax.set_xticklabels(flows_values)

        color_legend_patches = [mpatches.Patch(facecolor=color) for type, color in color_by_type.items()]
        color_legend_labels = [f"{type}" for type in color_by_type.keys()]
        leg1 = ax.legend(bbox_to_anchor=(1,  0.79),handles=color_legend_patches, labels=color_legend_labels, loc='upper right', handleheight=1.5)
        ax.add_artist(leg1)

        hatch_legend_patches = [mpatches.Patch(facecolor="gray", hatch=hatch) for rate, hatch in hatches.items()]
        hatch_legend_labels = [f"{rate} Gbps" for rate in hatches.keys()]
        ax.legend(handles=hatch_legend_patches, labels=hatch_legend_labels, loc='upper right', handleheight=1.5)
            
        plt.tight_layout()
        
        if output_folder:
            plt.savefig(os.path.join(output_folder, f"{key}_packets_metrics.png"))
        plt.close()


def plot_packets_not_inspected(plot_data, output_folder):    
    flows_list = ["10", "100", "1000"]
    for key in plot_data["key"].unique():
        subset_df = plot_data[plot_data["key"] == key]
        
        fig, ax = plt.subplots(figsize=(12, 6))
        rates_sorted = sorted(subset_df["rate"].unique(), key=lambda x: int(x))
        
        colors = dict(zip(flows_list, ["royalblue", "darkorange", "darkgreen"]))
        markers = dict(zip(flows_list, ["o", "*", "x"]))
        
        for flows in flows_list:
            flows_data = subset_df[subset_df["flows"] == flows]
            
            not_inspected_means = []
            not_inspected_stds = []
            
            for rate in rates_sorted:
                rate_data = flows_data[flows_data["rate"] == rate]
                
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
            
            ax.plot(rates_sorted, not_inspected_means, color=colors[flows], marker=markers[flows], markersize=8, label=flows, linestyle='-')
        
        ax.set_xlabel("Rate (Gbps)")
        ax.set_ylabel("Packets Not Inspected (%)")
        cores = key.split("_")[0]
        strategy = key.split("_", 1)[1]
        ax.set_title(f"Packets Not Inspected -- {cores} Cores, {strategy.upper()}")
        ax.legend(loc='best', handleheight=1.5)
        
        plt.tight_layout()
        
        if output_folder:
            plt.savefig(os.path.join(output_folder, f"{key}_line_packets_metrics.png"))
        plt.close()


def plot_cpu_usage(plot_data, output_folder):
    markers = {"10": "o", "100": "*", "1000": "x"}
    colors = {"25":"royalblue", "50":"darkorange", "75":"darkgreen", "100":"firebrick"}
    
    for key in plot_data["key"].unique():
        subset_df = plot_data[plot_data["key"] == key]
        
        fig, ax = plt.subplots(figsize=(12, 6))        
        for rate_idx, rate in enumerate(sorted(subset_df["rate"].unique(), key=lambda x: int(x))):
            rate_data = subset_df[subset_df["rate"] == rate]
            rate_data = rate_data.sort_values("flows")
            
            for _, row in rate_data.iterrows():
                flows = row["flows"]
                cpu_usages_all_runs = row["cpu_usage"]
                
                # Average across the 5 runs for each of the 80 periods
                num_periods = len(cpu_usages_all_runs[0]) if cpu_usages_all_runs else 0
                cpu_means_per_period = []
                
                for period_idx in range(num_periods):
                    period_values = [run[period_idx] for run in cpu_usages_all_runs if period_idx < len(run)]
                    cpu_means_per_period.append(np.mean(period_values))
                
                ax.plot(cpu_means_per_period, marker=markers[flows], markersize=5, color=colors[rate], linestyle='-')
        
        ax.set_xlabel("Monitoring Interval (s)")
        ax.set_ylabel("CPU Usage (%)")
        cores = key.split("_")[0]
        strategy = key.split("_", 1)[1]
        ax.set_title(f"CPU Usage -- {cores} Cores, {strategy.upper()}")
        ax.set_ylim(0, 101)

        markerlegend_patches = [ mlines.Line2D([], [], color='gray', marker=marker, linestyle='None', markersize=10) for flows, marker in markers.items()]
        markerlegend_labels = [f"{flows} Flows" for flows in markers.keys()]
        leg1 = ax.legend(bbox_to_anchor=(1, 0.79), handles=markerlegend_patches, labels=markerlegend_labels, loc='upper right', handleheight=1.5)
        ax.add_artist(leg1)
        color_legend_patches = [mlines.Line2D([0], [0], color=color) for type, color in colors.items()]
        color_legend_labels = [f"{rate} Gbps" for rate in colors.keys()]
        ax.legend(handles=color_legend_patches, labels=color_legend_labels, loc='upper right', handleheight=1.5)
        
        plt.tight_layout()
        
        if output_folder:
            plt.savefig(os.path.join(output_folder, f"{key}_cpu_usage.png"))
        plt.close()


def parse_results(input_folder, output_folder):
    if output_folder and not os.path.exists(output_folder):
        os.makedirs(output_folder)

    parsed_data = parse_folders(input_folder)
    to_df_list = []
    columns = ["key", "flows", "rate", "packets_sent", "suricata_packets", "dropped_packets", "alerts",  "cpu_usage"]
    for key, data in parsed_data.items():
        for flows, flows_data in data.items():
            for rate, metrics in flows_data.items():
                to_df_list.append((key, flows, rate, metrics["packets_sent"], metrics["suricata_packets"], metrics["dropped_packets"],  metrics["alerts"],  metrics["cpu_usage"]))
    plot_data = pd.DataFrame(to_df_list, columns=columns)
    plot_cpu_usage(plot_data, output_folder)
    plot_stacked_packets_metrics(plot_data, output_folder)
    plot_packets_not_inspected(plot_data, output_folder)

def main():
    parser = argparse.ArgumentParser(description='Process input and output folders')
    parser.add_argument('-i', '--input_folder', type=str, help='Path to input folder', required=True)
    parser.add_argument('-o', '--output_folder', type=str, help='Path to output folder', required=True)
    
    args = parser.parse_args()
    
    print(f"Input folder: {args.input_folder}")
    print(f"Output folder: {args.output_folder}")

    parse_results(args.input_folder, args.output_folder)

if __name__ == '__main__':
    main()