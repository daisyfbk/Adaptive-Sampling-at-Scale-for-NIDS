import json
import argparse
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
from pathlib import Path
import numpy as np

def main():
    parser = argparse.ArgumentParser(description="Collect alerts data from JSON files")
    parser.add_argument("-i", "--input_folder", type=str, help="Path to folder containing dataset folders")
    parser.add_argument("-o", "--output_folder", type=str, help="Path to folder to store graphs")
    args = parser.parse_args()

    folder_path = Path(args.input_folder)
    alerts_in_flow_distribution = {}
    
    # Iterate through datasets (first level)
    for dataset_folder in folder_path.iterdir():
        if dataset_folder.is_dir():
            dataset_name = dataset_folder.name
            alerts_in_flow_distribution[dataset_name] = {}
            
            # Iterate through pcaps (second level)
            for pcap_folder in dataset_folder.iterdir():
                if pcap_folder.is_dir():
                    pcap_name = pcap_folder.name
                    alerts_in_flow_distribution[dataset_name][pcap_name] = []
                    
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

    # Collect all packet counts across all subfolders
    # Create unified CDF graph with one line per dataset
    if len(alerts_in_flow_distribution) > 0:
        fig, ax = plt.subplots()
        colors = plt.cm.tab10(range(len(alerts_in_flow_distribution)))
        
        # Calculate 99th percentile across all datasets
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
                
                # Add a vertical line for the 99th percentile of the current dataset
                dataset_percentile_99 = np.percentile(all_counts, 99) if all_counts else 0
                ax.axvline(x=dataset_percentile_99,color=colors[idx], linestyle='--', linewidth=1)
        
        # ax.axvline(x=percentile_99, color='red', linestyle='--', linewidth=2)
        ax.text(percentile_99 + 90, 0.5, f'99th Percentile\n' + '\n'.join([f'{dataset_name}: {np.percentile(all_counts, 99):.0f}' 
                     for dataset_name, pcap_dict in alerts_in_flow_distribution.items() 
                     for all_counts in [sorted([count for counts in pcap_dict.values() for count in counts])]]),
             color='black', fontsize=10, ha='center', va='center', 
             bbox=dict(facecolor='white', alpha=0.5, edgecolor='black', linestyle='--'))
        
        ax.set_xlabel("Position in Flow (packets)", fontsize=12)
        ax.set_ylabel("CDF", fontsize=12)
        ax.set_title("CDF of Packet Position for Alert-Triggering Packets in a Flow")
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))
        ax.legend(loc='best')
        ax.grid(True, alpha=0.3)
        
        output_file = Path(args.output_folder) / "complete_cdf.png"
        fig.savefig(output_file)
        fig.clear()
        print(f"Saved unified graph to {output_file}")
    
    # Create individual CDF graphs for each subfolder
    # for subfolder_name, packet_counts in alerts_in_flow_distribution.items():
    #     if len(packet_counts) > 0:
    #         sorted_counts = sorted(packet_counts)
    #         cdf = [i / len(sorted_counts) for i in range(1, len(sorted_counts) + 1)]
    #         fig, ax = plt.subplots()
    #         ax.plot(sorted_counts, cdf)
    #         ax.set_xlabel("Position in Flow (packets)")
    #         ax.set_ylabel("CDF")
    #         ax.set_title(f"CDF of Packet Position for Alert-Triggering Packets in a Flow")
    #         ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    #         ax.grid(True, alpha=0.3)
            
    #         output_file = Path(args.graphs_folder) / f"{subfolder_name}_cdf.png"
    #         fig.savefig(output_file)
    #         fig.clear()
    #         print(f"Saved graph to {output_file}")
    
        
    

if __name__ == "__main__":
    main()