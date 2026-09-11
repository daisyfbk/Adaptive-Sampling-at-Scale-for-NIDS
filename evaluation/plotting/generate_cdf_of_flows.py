import os
import argparse
import numpy as np
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D


colors = ["#318526", "#FA5C06", "#4169E1", "#c8ac0d", "#9467bd"]


def read_flows(filename):
    packets = []
    bytes = []
    
    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            split_line = line.split(',')
            if split_line:
                packets.append(int(split_line[0].strip()))
                if len(split_line) > 1:
                    bytes.append(int(split_line[1].strip()))
    
    return packets, bytes

# def plot_cdf(packets, output_file):
#     fig, ax = plt.subplots(1, 1, figsize=(10, 4))

#     # Flow-count CDF: each flow contributes equally.
#     sorted_packets = np.sort(packets)
#     cdf_packets = np.arange(1, len(sorted_packets) + 1) / len(sorted_packets)
#     ax.plot(sorted_packets, cdf_packets, color=colors[0], label='Flow Length', linewidth=3)

#     # Packet-weighted CDF: each flow contributes proportionally to its size.
#     unique_flow_lengths, num_flows_per_length = np.unique(sorted_packets, return_counts=True)
#     packets_per_flowsize = unique_flow_lengths * num_flows_per_length
#     cdf_packet_share = np.cumsum(packets_per_flowsize) / np.sum(packets_per_flowsize)
#     ax.plot(unique_flow_lengths, cdf_packet_share, linestyle="--", color=colors[1], label='Packet Share', linewidth=3)

#     ax.set_xlabel('Packets')
#     ax.set_ylabel('CDF')
#     ax.set_xscale('log')
#     ax.grid(True)
#     ax.legend(loc='lower right', fontsize=12)
    
#     plt.tight_layout()
#     plt.savefig(output_file, dpi=400)
#     print(f"Plot saved to {output_file}")
#     plt.savefig(output_file.replace(".png", ".eps"))

def plot_combined_cdf(subfolder_data, output_file):
    """Plot CDF for all subfolders on a single figure."""
    fig, ax = plt.subplots(1, 1, figsize=(10, 6))
    model_handles = []
    
    for idx, (subfolder_name, packets) in enumerate(subfolder_data.items()):
        color = colors[idx % len(colors)]
        model_handles.append(Line2D([0], [0], color=colors[idx], linewidth=2, label=subfolder_name))
        
        # Flow-count CDF: each flow contributes equally.
        sorted_packets = np.sort(packets)
        cdf_packets = np.arange(1, len(sorted_packets) + 1) / len(sorted_packets)
        ax.plot(sorted_packets, cdf_packets, color=color, label=subfolder_name, linewidth=3)

        # Packet-weighted CDF: each flow contributes proportionally to its size.
        unique_flow_lengths, num_flows_per_length = np.unique(sorted_packets, return_counts=True)
        packets_per_flowsize = unique_flow_lengths * num_flows_per_length
        cdf_packet_share = np.cumsum(packets_per_flowsize) / np.sum(packets_per_flowsize)
        ax.plot(unique_flow_lengths, cdf_packet_share, linestyle="--", color=color, label='Packet Share', linewidth=3, drawstyle='steps-post')
    
    ax.set_xlabel('Packets')
    ax.set_ylabel('CDF')
    ax.set_xscale('log')
    ax.grid(True)


    dataset_legend = ax.legend(handles=model_handles, loc="lower right", fontsize=12)
    ax.add_artist(dataset_legend)
    type_handles = [
                Line2D([0], [0], color="black", linewidth=2, linestyle="-", label="Flow Length"),
                Line2D([0], [0], color="black", linewidth=2, linestyle="--", label="Packet Share"),
            ]
    ax.legend(handles=type_handles, loc="lower left", bbox_to_anchor=(0.52, 0.0), fontsize=12)
    ax.set_xscale("log")
    
    plt.tight_layout()
    plt.savefig(output_file, dpi=400)
    print(f"Combined plot saved to {output_file}")
    plt.savefig(output_file.replace(".png", ".eps"))

def find_txt_file(folder):
    """Find the first .txt file in a folder."""
    for file in os.listdir(folder):
        if file.endswith('.txt'):
            return os.path.join(folder, file)
    return None

def process_subfolders(parent_folder, output_folder):
    """Process all subfolders in parent_folder and generate a combined group plot."""
    os.makedirs(output_folder, exist_ok=True)
    
    subfolders = [d for d in os.listdir(parent_folder) 
                  if os.path.isdir(os.path.join(parent_folder, d))]
    
    if not subfolders:
        print(f"No subfolders found in {parent_folder}")
        return
    
    subfolder_data = {}
    
    for subfolder_name in sorted(subfolders):
        subfolder_path = os.path.join(parent_folder, subfolder_name)
        txt_file = find_txt_file(subfolder_path)
        
        if txt_file is None:
            print(f"Warning: No .txt file found in {subfolder_path}")
            continue
        
        print(f"Processing {subfolder_name} from {txt_file}")
        packets, _ = read_flows(txt_file)
        subfolder_data[subfolder_name] = packets
    
    if subfolder_data:
        plt.rcParams.update({'font.size': 14})
        output_file = os.path.join(output_folder, "CDF_combined.png")
        plot_combined_cdf(subfolder_data, output_file)
        plt.close()

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Plot combined CDF of flow packets from all subfolders')
    parser.add_argument('-p', '--parent_folder', help='Parent folder containing subfolders with .txt files', required=True)
    parser.add_argument('-o', '--output_folder', help='Output folder for the combined plot', required=True)
    args = parser.parse_args()

    process_subfolders(args.parent_folder, args.output_folder)
    