import argparse
import ipaddress
from scapy.all import Ether, IP, TCP, wrpcap
import os
import random
import string

START_PORT = 20
END_PORT = 65535


def load_flows_from_file(file_path):
    """Load flows from file. Each line contains bytes for that flow."""
    flows = []
    with open(file_path, 'r') as f:
        total_pkts = 0
        for line in f:
            line = line.strip()
            if line:
                num_packets, num_bytes =  map(int, line.split(','))
                total_pkts += num_packets
                flows.append((num_packets, num_bytes))

        print(f"Total packets across all flows: {total_pkts}")
    return flows


def generate_pcaps(flows_file, output_folder):
    flows = load_flows_from_file(flows_file)
    
    if not os.path.exists(output_folder):
        os.makedirs(output_folder)
    
    current_ip = ipaddress.ip_address("172.16.0.0")
    base_dst_ip = "192.168.0.1"
    
    # For each second of duration
    packets = []
    current_port = START_PORT
    
    for flow_idx, (num_packets, num_bytes) in enumerate(flows):            
        base_pkt_len = len(Ether() / IP() / TCP())
        bytes_per_packet = max(0, int(num_bytes / num_packets) - base_pkt_len)
        for pkt_idx in range(num_packets):
            payload_len = max(0, bytes_per_packet - base_pkt_len - 4)  # Subtract 4 bytes for safety
            payload = ''.join(random.choices(string.ascii_letters, k=payload_len))
            
            # Create TCP packet
            pkt = Ether(src="08:c0:eb:d1:fa:5b", dst="08:c0:eb:d1:f9:d6") / IP(src=str(current_ip), dst=base_dst_ip) / TCP(sport=current_port, dport=START_PORT) / payload
            packets.append(pkt)

        current_port += 1
        
    # Write packets to PCAP file for this second
    output_file = os.path.join(output_folder, f"base_flows.pcap")
    wrpcap(output_file, packets)
    print(f"Generated {output_file} with {len(packets)} flows")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Generate PCAP files with flows from a text file')
    parser.add_argument('-f', '--flows_file', type=str, required=True,
                        help='File containing bytes per line')
    parser.add_argument('-o', '--output_folder', type=str, required=True,
                        help='Output folder for PCAP files')
    
    args = parser.parse_args()
    
    generate_pcaps(args.flows_file, args.output_folder)
