import os
import argparse
import numpy as np
import matplotlib.pyplot as plt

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

def plot_cdf(packets, output_file):
    fig, ax1 = plt.subplots(1, 1, figsize=(10, 4))

    # Flow-count CDF: each flow contributes equally.
    sorted_packets = np.sort(packets)
    cdf_packets = np.arange(1, len(sorted_packets) + 1) / len(sorted_packets)
    ax1.plot(sorted_packets, cdf_packets, color=colors[0], label='Flow Length', linewidth=3)

    # Packet-weighted CDF: each flow contributes proportionally to its size.
    unique_sizes, flows_per_size = np.unique(sorted_packets, return_counts=True)
    packets_per_flowsize = unique_sizes * flows_per_size
    cdf_packet_share = np.cumsum(packets_per_flowsize) / np.sum(packets_per_flowsize)
    ax1.plot(unique_sizes, cdf_packet_share, linestyle="--", color=colors[1], label='Packet Share', linewidth=3)

    ax1.set_xlabel('Packets')
    ax1.set_ylabel('CDF')
    ax1.set_xscale('log')
    ax1.grid(True)
    ax1.legend(loc='lower right', fontsize=12)
    
    plt.tight_layout()
    plt.savefig(output_file, dpi=400)
    print(f"Plot saved to {output_file}")
    plt.savefig(output_file.replace(".png", ".eps"))

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Plot CDF of flow packets')
    parser.add_argument('-i', '--input_file', help='Input file with flows (packets per line)', required=True)
    parser.add_argument('-o', '--output_folder', help='Output folder for the plot', default='cdf_plot.png', required=True)
    args = parser.parse_args()

    packets, _ = read_flows(args.input_file)

    os.makedirs(args.output_folder, exist_ok=True)
    output_file = args.output_folder + "/CDF_" + os.path.basename(args.input_file).replace(".txt", "") + ".png"

    plt.rcParams.update({'font.size': 14})
    plot_cdf(packets, output_file)