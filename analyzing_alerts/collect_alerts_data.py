import json
import argparse
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
from pathlib import Path
import numpy as np

def parse_files(folder_path):
    alerts_in_flow_distribution = {}
    alerts_by_severity = {}
    
    for dataset_folder in folder_path.iterdir():
        if dataset_folder.is_dir():
            dataset_name = dataset_folder.name
            alerts_in_flow_distribution[dataset_name] = {}
            alerts_by_severity[dataset_name] = {}
            
            for pcap_folder in dataset_folder.iterdir():
                if pcap_folder.is_dir():
                    pcap_name = pcap_folder.name
                    alerts_in_flow_distribution[dataset_name][pcap_name] = []
                    alerts_by_severity[dataset_name][pcap_name] = {}
                    
                    eve_file = pcap_folder / "eve.json"
                    if eve_file.exists():
                        alerts_already_seen = {}
                        with open(eve_file, 'r') as f:
                            for line in f.readlines():
                                alert = json.loads(line)
                                if alert.get("event_type") == "alert":
                                    flow_id = alert.get("flow_id", "")
                                    flow_data = alert.get("flow", {})
                                    if flow_id not in alerts_already_seen:
                                        alerts_already_seen[flow_id] = set()

                                    alert_data = alert.get("alert", {})
                                    signature_key = alert_data.get("gid", "") + alert_data.get("signature_id", "") + alert_data.get("rev", "")
                                    if signature_key not in alerts_already_seen[flow_id]:
                                        alerts_already_seen[flow_id].add(signature_key)
                                        pkts_toserver = flow_data.get("pkts_toserver", 0)
                                        pkts_toclient = flow_data.get("pkts_toclient", 0)
                                        packet_num_in_flow = pkts_toserver + pkts_toclient
                                        alerts_in_flow_distribution[dataset_name][pcap_name].append(packet_num_in_flow)
                                        
                                        severity = alert_data.get("severity", "unknown")
                                        if severity not in alerts_by_severity[dataset_name][pcap_name]:
                                            alerts_by_severity[dataset_name][pcap_name][severity] = []
                                        alerts_by_severity[dataset_name][pcap_name][severity].append(packet_num_in_flow)
    
    return alerts_in_flow_distribution, alerts_by_severity

def plot_cdf(alerts_in_flow_distribution, output_folder):
    if len(alerts_in_flow_distribution) > 0:
        fig, ax = plt.subplots()
        colors = plt.cm.tab10(range(len(alerts_in_flow_distribution)))
        
        all_data = []
        for pcap_dict in alerts_in_flow_distribution.values():
            for packet_counts in pcap_dict.values():
                all_data.extend(packet_counts)
        percentile_99 = np.percentile(all_data, 99) if all_data else 0
        
        for idx, (dataset_name, pcap_dict) in enumerate(alerts_in_flow_distribution.items()):
            all_counts = []
            for packet_counts in pcap_dict.values():
                all_counts.extend(packet_counts)
            
            if len(all_counts) > 0:
                sorted_counts = sorted(all_counts)
                cdf = [i / len(sorted_counts) for i in range(1, len(sorted_counts) + 1)]
                ax.plot(sorted_counts, cdf, label=dataset_name, color=colors[idx])
                
                dataset_percentile_99 = np.percentile(all_counts, 99) if all_counts else 0
                ax.axvline(x=dataset_percentile_99, color=colors[idx], linestyle='--', linewidth=1)
        
        ax.text(percentile_99+700, 0.5, f'99th Percentile\n' + '\n'.join([f'{dataset_name}: {np.percentile(all_counts, 99):.0f}' 
                     for dataset_name, pcap_dict in alerts_in_flow_distribution.items() 
                     for all_counts in [sorted([count for counts in pcap_dict.values() for count in counts])]]),
             color='black', fontsize=10, ha='center', va='center', 
             bbox=dict(facecolor='white', alpha=0.5, edgecolor='black', linestyle='--'))
        
        ax.set_xlabel("Position in Flow (packets)", fontsize=12)
        ax.set_ylabel("CDF", fontsize=12)
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))
        ax.legend(loc='best')
        ax.grid(True, alpha=0.3)
        
        output_file = Path(output_folder) / "complete_cdf.png"
        fig.savefig(output_file)
        fig.clear()
        print(f"Saved unified graph to {output_file}")


def plot_severity_distribution(alerts_by_severity, output_folder):
    severity_map = {1: 'critical', 2: 'warning', 3: 'informative'}
    severity_colors = {dataset_name: color for dataset_name, color in zip(alerts_by_severity.keys(), plt.cm.tab10(range(len(alerts_by_severity))))}
    
    for severity_level, severity_name in severity_map.items():
        fig, ax = plt.subplots()
        for dataset_name, pcap_dict in alerts_by_severity.items():
            all_counts = []
            for severity_dict in pcap_dict.values():
                if severity_level in severity_dict:
                    all_counts.extend(severity_dict[severity_level])
            
            if len(all_counts) > 0:
                sorted_counts = sorted(all_counts)
                cdf = [i / len(sorted_counts) for i in range(1, len(sorted_counts) + 1)]
                ax.plot(sorted_counts, cdf, label=f"{dataset_name}", color=severity_colors[dataset_name], linewidth=2)
        
        ax.set_xlabel("Position in Flow (packets)", fontsize=12)
        ax.set_ylabel("CDF", fontsize=12)
        ax.set_title(r"$\bf{" + severity_name.capitalize() + "}$" + " Alerts", fontsize=14)
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))
        ax.legend(loc='best')
        ax.grid(True, alpha=0.3)
        
        output_file = Path(output_folder) / f"severity_cdf_{severity_name}.png"
        fig.savefig(output_file)
        fig.clear()
        print(f"Saved {severity_name} CDF to {output_file}")

def main():
    parser = argparse.ArgumentParser(description="Collect alerts data from JSON files")
    parser.add_argument("-i", "--input_folder", type=str, help="Path to folder containing dataset folders")
    parser.add_argument("-o", "--output_folder", type=str, help="Path to folder to store graphs")
    args = parser.parse_args()

    folder_path = Path(args.input_folder)
    alerts_in_flow_distribution, alerts_by_severity = parse_files(folder_path)
    plot_cdf(alerts_in_flow_distribution, args.output_folder)
    plot_severity_distribution(alerts_by_severity, args.output_folder)
    
if __name__ == "__main__":
    main()