import dpkt
import argparse
import matplotlib.pyplot as plt

colors = ["#318526", "#FA5C06", "#4169E1", "#c8ac0d", "#9467bd"]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('-f', '--file', type=str, help='Path to the pcap file', required=True)
    parser.add_argument('-i', '--interval', type=float, help='Interval (seconds) to aggregate packets for throughput calculation', required=True)
    parser.add_argument('-l', '--time_limit', type=float, help='Time limit (seconds) to stop processing packets', required=False)
    parser.add_argument('-m', '--max_throughput', type=float, help='Maximum throughput (gbps) to display on the plot', required=True)
    parser.add_argument('-o', '--output_folder', type=str, help='Path to output folder', required=True)

    args = parser.parse_args()
    with open(args.file, "rb") as f:
        file_name = args.file.split('/')[-1].split('.')[0]
        pcap = dpkt.pcapng.Reader(f)
        packet_count = 0
        byte_count = 0

        per_interval_throughput = []

        pcap_initial_time = None
        current_time = None
        seconds = 0
        for timestamp, buf in pcap:
            if current_time is None:
                current_time = pcap_initial_time =timestamp

            if args.time_limit is not None and timestamp - pcap_initial_time > args.time_limit:
                break

            while timestamp - current_time >= args.interval:
                per_interval_throughput.append((seconds, byte_count))
                current_time += args.interval
                byte_count = 0
                seconds += args.interval

            byte_count += len(buf)
            packet_count += 1

            if packet_count % 1000000 == 0:
                print(f"Processed {packet_count} packets")

        # Append the last interval if it has any data
        if byte_count > 0:
            per_interval_throughput.append((seconds, byte_count))

        # Extract time and throughput data
        times = [t for t, _ in per_interval_throughput]
        throughputs = [b/args.interval for _, b in per_interval_throughput]

        local_max_throughput = max(throughputs)
        adjusted_time = [i for i in range(0, len(times)+1)]
        adjusted_througputs = [0]
        adjusted_througputs.extend([(t / local_max_throughput) * args.max_throughput for t in throughputs])

        plt.rcParams.update({'font.size': 16})

        # Create the line chart
        plt.figure(figsize=(8, 6))
        plt.grid(True, alpha=0.4)
        plt.plot(adjusted_time, adjusted_througputs, linewidth=3, color=colors[0])
        plt.xlabel(f'Time (s)')
        plt.xlim([-1, max(adjusted_time)+1])
        plt.ylabel('Gbps')
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        plt.show()
        plt.savefig(f'{args.output_folder}/{file_name}_throughput_{args.interval}s.eps', dpi=400)
        plt.savefig(f'{args.output_folder}/{file_name}_throughput_{args.interval}s.png', dpi=400)
        output_file = f'{file_name}_throughput_{args.interval}s.csv'
        with open(output_file, 'w') as f:
            for t, b in per_interval_throughput:
                f.write(f"{t/args.interval},{b/args.interval}\n")

        output_file = f'{file_name}_throughput_gbps.csv'
        with open(output_file, "w") as f:
            for t, b in zip(adjusted_time, adjusted_througputs):
                f.write(f"{t},{b}\n")
    

if __name__ == "__main__":
    main()
    