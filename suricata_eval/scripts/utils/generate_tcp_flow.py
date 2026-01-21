import os
import argparse
import random
import string
from scapy.all import Ether, IP, TCP, Raw, wrpcap


MTU=1500

SRC_MAC="00:00:00:00:00:00"
DST_MAC="00:00:00:00:00:00"

SRC_IP="192.168.10.10"
DST_IP="192.168.10.20"

SRC_PORT = random.randint(49152, 65535)
DST_PORT = random.randint(49152, 65535)


def generate_tcp_flow(payload, position="start", output_folder=None):
    """
    Generate a complete TCP flow with SYN, SYN-ACK, data packets, and FIN.
    
    Args:
        payload: String payload (max 64 bytes)
        position: Where to place payload - "start", "mid", "end", or "random"
        DST_IP: Destination IP address
        DST_PORT: Destination port
        output_folder: Output pcap file path
    """
    if len(payload) > 64:
        raise ValueError("Payload must be max 64 bytes")
    
    seq = 1000
    ack = 2000
    packets = []
    
    # SYN
    syn = Ether(src=SRC_MAC, dst=DST_MAC) / IP(dst=DST_IP, src=SRC_IP) / TCP(sport=SRC_PORT, dport=DST_PORT, flags="S", seq=seq)
    packets.append(syn)
    
    # SYN-ACK
    syn_ack = Ether(src=SRC_MAC, dst=DST_MAC) / IP(dst=SRC_IP, src=DST_IP) / TCP(sport=DST_PORT, dport=SRC_PORT, flags="SA", seq=ack, ack=seq+1)
    packets.append(syn_ack)
    
    seq += 1
    ack += 1
    
    # Client data with payload
    data1 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(dst=DST_IP, src=SRC_IP) / TCP(sport=SRC_PORT, dport=DST_PORT, flags="A", seq=seq, ack=ack)
    data_payload = build_payload(len(data1), payload, position)
    data1 = data1 / Raw(data_payload)
    packets.append(data1)
    
    seq += len(data_payload)
    
    # Server data response
    data2 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(dst=SRC_IP, src=DST_IP) / TCP(sport=DST_PORT, dport=SRC_PORT, flags="A", seq=ack, ack=seq)
    server_payload = build_payload(len(data2), payload, position)
    data2 = data2 / Raw(server_payload)
    packets.append(data2)
    
    ack += len(server_payload)
    
    # Client data response
    data3 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(dst=DST_IP, src=SRC_IP) / TCP(sport=SRC_PORT, dport=DST_PORT, flags="A", seq=seq, ack=ack)
    client_payload = build_payload(len(data3), payload, position)
    data3 = data3 / Raw(client_payload)
    packets.append(data3)
    
    seq += len(client_payload)
    
    # Client FIN
    fin1 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(dst=DST_IP, src=SRC_IP) / TCP(sport=SRC_PORT, dport=DST_PORT, flags="FA", seq=seq, ack=ack)
    packets.append(fin1)
    
    # Server FIN-ACK
    fin2 = Ether(src=SRC_MAC, dst=DST_MAC) / IP(dst=SRC_IP, src=DST_IP) / TCP(sport=DST_PORT, dport=SRC_PORT, flags="FA", seq=ack, ack=seq+1)
    packets.append(fin2)
    
    if not os.path.exists(output_folder):
        os.mkdir(output_folder)
        
    wrpcap(output_folder+"tcp_flows.pcap", packets)
    

def build_payload(base_pkt_size, payload, position):
    payload_data_len = MTU - base_pkt_size - len(payload)
    payload_data = ''.join(random.choices(string.ascii_letters, k=payload_data_len))
    if position == "start":
        final_payload = payload_data + payload
    else:
        final_payload = payload + payload_data
    
    return final_payload

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate TCP flow with payload")
    parser.add_argument("payload", help="Payload string (max 32 chars)")
    parser.add_argument("-p", "--position", choices=["start", "end"], default="end", help="Payload position")
    parser.add_argument("-o", "--output_folder", help="Output pcap file")
    
    args = parser.parse_args()

    if len(args.payload) > 32:
        print("Payload bigger than supported, it should be smaller than 64 chars")
    else:
        generate_tcp_flow(args.payload, args.position, args.output_folder)
        print("TCP flow generated successfully")