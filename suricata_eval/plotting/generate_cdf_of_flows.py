import argparse
import numpy as np
import os

import matplotlib.pyplot as plt

def parse_arguments():
    parser = argparse.ArgumentParser(description='Plot CDF of flow packets and bytes')
    parser.add_argument('-i', '--input_file', help='Input file with flows (packets,bytes per line)')
    parser.add_argument('-o', '--output_folder', help='Output folder for the plot', default='cdf_plot.png')
    return parser.parse_args()

def read_flows(filename):
    packets = []
    bytes_list = []
    
    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if line:
                parts = line.split(',')
                packets.append(int(parts[0]))
                bytes_list.append(int(parts[1]))
    
    return packets, bytes_list

def plot_cdf(packets, bytes_list, output_file):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    
    # CDF for packets
    sorted_packets = np.sort(packets)
    cdf_packets = np.arange(1, len(sorted_packets) + 1) / len(sorted_packets)
    ax1.plot(sorted_packets, cdf_packets)
    ax1.set_xlabel('Packets')
    ax1.set_ylabel('CDF')
    ax1.set_title('CDF of Packets per Flow')
    ax1.set_xscale('log')
    ax1.grid(True)
    
    # CDF for bytes
    sorted_bytes = np.sort(bytes_list)
    cdf_bytes = np.arange(1, len(sorted_bytes) + 1) / len(sorted_bytes)
    ax2.plot(sorted_bytes, cdf_bytes)
    ax2.set_xlabel('Bytes')
    ax2.set_ylabel('CDF')
    ax2.set_title('CDF of Bytes per Flow')
    ax2.set_xscale('log')
    ax2.grid(True)
    
    plt.tight_layout()
    plt.savefig(output_file)
    print(f"Plot saved to {output_file}")

if __name__ == '__main__':
    args = parse_arguments()
    packets, bytes_list = read_flows(args.input_file)
    output_file = args.output_folder + "/CDF_" + os.path.basename(args.input_file).replace(".txt", "") + "_flows.png"
    plot_cdf(packets, bytes_list, output_file)