# This script reads the flows from and alert file (txt) and extracts the alerted flows from its respective pcaps. 
# It then merges the individual flow pcaps into a single pcap for each original pcap.

import argparse
import glob
import os
import subprocess


def read_flows_from_file(input_file):
    flows = {}
    with open(input_file, 'r') as f:
        for line in f.readlines():
            clean_line = line.strip()
            if "Processing" in clean_line:
                split_line = clean_line.split()
                dataset_name = split_line[1]
                pcap_name = split_line[-1]

            if "Src" in clean_line:
                if dataset_name not in flows:
                    flows[dataset_name] = {}
                if pcap_name not in flows[dataset_name]:
                    flows[dataset_name][pcap_name] = []
               
                flow = {}
                split_line = clean_line.split(",")
                for field in split_line:
                    if "Src IP" in field:
                        flow["src_ip"] = field.split(":")[1].strip()
                    elif "Dst IP" in field:
                        flow["dst_ip"] = field.split(":")[1].strip()
                    elif "Src Port" in field:
                        flow["src_port"] = field.split(":")[1].strip()
                    elif "Dst Port" in field:
                        flow["dst_port"] = field.split(":")[1].strip()
                    elif "Protocol" in field:
                        flow["protocol"] = field.split(":")[1].strip()

                flows[dataset_name][pcap_name].append(flow)

    return flows

def get_flows_from_pcap(flows, pcaps_folder, output_folder):
    for dataset_name, pcap_dict in flows.items():
        print(f"Processing dataset: {dataset_name}")
        if dataset_name != "CUPID":
            continue

        for pcap_name, flow_list in pcap_dict.items():
            pcap_file = f"{pcaps_folder}/{dataset_name}/{pcap_name}.pcap"
            if not os.path.exists(pcap_file):
                pcap_file = f"{pcaps_folder}/{dataset_name}/{pcap_name}.pcapng"

            print(f"Extracting flows from {pcap_file}...")
            if os.path.exists(pcap_file):   
                print(f"Found pcap: {pcap_file}")         
                i = 0
                for flow in flow_list:
                    if flow["protocol"].lower() == "tcp":
                        filter_str = f"ip.addr=={flow['src_ip']} && ip.addr=={flow['dst_ip']} && tcp.port=={flow['src_port']} && tcp.port=={flow['dst_port']}"
                    else:
                        filter_str = f"ip.addr=={flow['src_ip']} && ip.addr=={flow['dst_ip']} && udp.port=={flow['src_port']} && udp.port=={flow['dst_port']}"
                    
                    print(filter_str)
                    output_file = f"{output_folder}/{pcap_name}_{i}.pcap"
                    subprocess.run([
                        "tshark", "-Q", "-r", pcap_file, "-w", output_file, "-Y", filter_str
                    ])
                    i += 1
                    
                individual_files = glob.glob(f"{output_folder}/{pcap_name}_*.pcap")
                subprocess.run(["mergecap", "-w", f"{output_folder}/{pcap_name}.pcap"] + individual_files)
                subprocess.run(["rm"] + individual_files)

def main():
    parser = argparse.ArgumentParser(description="Collect alerts data from JSON files")
    parser.add_argument("-i", "--input_file", type=str, help="File containing flows to collect")
    parser.add_argument("-p", "--pcaps_folder", type=str, help="Path to folder containing pcaps")
    parser.add_argument("-o", "--output_folder", type=str, help="Path to folder to store pcaps")
    args = parser.parse_args()

    flows = read_flows_from_file(args.input_file)
    get_flows_from_pcap(flows, args.pcaps_folder, args.output_folder)



if __name__ == "__main__":
    main()