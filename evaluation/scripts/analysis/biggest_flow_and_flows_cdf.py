import argparse
import importlib
import json
import os
from pathlib import Path


def extract_flow_packet_sizes(eve_file):
    flow_packet_sizes = []

    try:
        with open(eve_file, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)

                    if event.get('event_type') == 'flow' and 'flow' in event:
                        flow = event['flow']
                        pkts_toserver = flow.get('pkts_toserver', 0)
                        pkts_toclient = flow.get('pkts_toclient', 0)
                        total_packets = pkts_toserver + pkts_toclient
                        if total_packets > 58840:
                            print(flow)
                        flow_packet_sizes.append(total_packets)
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        print(f"Error: File '{eve_file}' not found.")
        return None

    return flow_packet_sizes


def find_biggest_flow(eve_file, n=10):
    flow_packet_sizes = extract_flow_packet_sizes(eve_file)
    if flow_packet_sizes is None:
        return None

    if not flow_packet_sizes:
        return None

    total_packets_all = sum(flow_packet_sizes)

    # Sort flows by packet count in descending order
    sorted_sizes = sorted(flow_packet_sizes, reverse=True)
    top_n = sorted_sizes[:n]
    
    # Calculate packet contribution percentages
    result = {
        'total_packets_all_flows': total_packets_all,
        'top_flows': []
    }
    
    for idx, total_packets in enumerate(top_n, 1):
        percentage = (total_packets / total_packets_all * 100) if total_packets_all > 0 else 0
        result['top_flows'].append({
            'rank': idx,
            'total_packets': total_packets,
            'percentage_of_total': round(percentage, 2)
        })
    
    top_n_total = sum(top_n)
    result['top_n_total_packets'] = top_n_total
    result['top_n_percentage_of_total'] = round((top_n_total / total_packets_all * 100) if total_packets_all > 0 else 0, 2)
    
    return result


def plot_flow_size_cdf(flow_packet_sizes, output_path):
    try:
        plt = importlib.import_module('matplotlib.pyplot')
    except ModuleNotFoundError:
        print("Matplotlib is not installed. Install it with: pip install matplotlib")
        return False

    positive_sizes = [size for size in flow_packet_sizes if size > 0]
    if not positive_sizes:
        print("No positive flow sizes found; skipping CDF plot (log scale requires values > 0).")
        return False

    sorted_sizes = sorted(positive_sizes)
    total = len(sorted_sizes)
    cdf = [(idx + 1) / total for idx in range(total)]

    plt.figure(figsize=(8, 5))
    plt.step(sorted_sizes, cdf, where='post', linewidth=2)
    plt.xscale('log')
    plt.xlabel('Flow size (packets)')
    plt.ylabel('CDF')
    plt.title('CDF of Flow Size')
    plt.grid(True, which='both', linestyle='--', alpha=0.4)
    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()
    return True


def plot_packet_share_by_flow_size_cdf(flow_packet_sizes, output_path):
    try:
        plt = importlib.import_module('matplotlib.pyplot')
    except ModuleNotFoundError:
        print("Matplotlib is not installed. Install it with: pip install matplotlib")
        return False

    positive_sizes = [size for size in flow_packet_sizes if size > 0]
    if not positive_sizes:
        print("No positive flow sizes found; skipping packet-share CDF plot.")
        return False

    size_to_count = {}
    for size in positive_sizes:
        size_to_count[size] = size_to_count.get(size, 0) + 1

    sorted_sizes = sorted(size_to_count)
    total_packets = sum(positive_sizes)

    cumulative_packets = 0
    packet_share_cdf = []
    for size in sorted_sizes:
        packets_for_size = size * size_to_count[size]
        cumulative_packets += packets_for_size
        packet_share_cdf.append(cumulative_packets / total_packets)

    plt.figure(figsize=(8, 5))
    plt.step(sorted_sizes, packet_share_cdf, where='post', linewidth=2, color='tab:orange')
    plt.xscale('log')
    plt.xlabel('Flow size (packets)')
    plt.ylabel('Cumulative share of total packets')
    plt.title('CDF of Packet Contribution by Flow Size')
    plt.grid(True, which='both', linestyle='--', alpha=0.4)
    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()
    return True


def parse_args():
    parser = argparse.ArgumentParser(description='Find top-N biggest flows and plot flow-size CDF.')
    parser.add_argument('-e', '--eve_file', help='Path to eve.json file')
    parser.add_argument('--top-n', type=int, default=10, help='Number of top flows to report (default: 20)')
    parser.add_argument('-o', '--output-folder', help='Output folder for CDF figure')
    return parser.parse_args()


if __name__ == '__main__':
    args = parse_args()
    if not os.path.exists(args.output_folder):
        os.makedirs(args.output_folder)

    result = find_biggest_flow(args.eve_file, n=args.top_n)
    
    if result:
        print(json.dumps(result, indent=2))

        flow_packet_sizes = extract_flow_packet_sizes(args.eve_file)
        if flow_packet_sizes:
            output_file = os.path.join(args.output_folder, "flow_size_cdf.png")
            if plot_flow_size_cdf(flow_packet_sizes, output_file):
                print(f"Saved CDF plot to: {output_file}")

            output_file_weighted = os.path.join(args.output_folder, "flow_size_packet_share_cdf.png")
            if plot_packet_share_by_flow_size_cdf(flow_packet_sizes, output_file_weighted):
                print(f"Saved packet-share CDF plot to: {output_file_weighted}")
    else:
        print("No flow events found in the file.")
