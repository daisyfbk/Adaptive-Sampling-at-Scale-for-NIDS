import argparse
import os
import json
import re
import matplotlib.pyplot as plt
import numpy as np

def parse_suricata_log(path):
    suricata_log_path = os.path.join(path, "suricata.log")
    total_packets = 0
    alerts = 0
    if os.path.exists(suricata_log_path):
        with open(suricata_log_path, 'r') as f:
            for line in f:
                if "counters: Alerts:" in line:
                    alerts_match = re.search(r'Alerts:\s*(\d+)', line)
                    if alerts_match:
                        alerts = int(alerts_match.group(1))

                if "packets:" in line and "drops:" in line:
                    packets = re.search(r'packets:\s*(\d+)', line)
                    drops = re.search(r'drops:\s*(\d+)', line)
                    if packets and drops:
                        total_packets = int(packets.group(1))
    
    return total_packets, alerts

def parse_stats_log(path):
    total_packets = 0    
    total_drops = 0
    stats_log_path = os.path.join(path, "stats.log")
    if os.path.exists(stats_log_path):
        with open(stats_log_path, 'r') as f:
            lines = f.readlines()
            for line in reversed(lines):
                if "decoder.pkts" in line:
                    total_processed_match = re.search(r'(\d+)$', line)
                    if total_processed_match:
                        total_packets = int(total_processed_match.group(1))
    
                # capture.kernel_drops appear after decoder.pkts starting from the end of the file
                if "capture.kernel_drops" in line:
                    drops_match = re.search(r'(\d+)$', line)
                    if drops_match:
                        total_drops = int(drops_match.group(1))
                        total_packets += total_drops
                    break

                if "capture.kernel_packets" in line:
                    break
    
    return total_packets, total_drops

def parse_eve_json(path):
    eve_file = os.path.join(path, "eve.json")
    alerts_already_seen = {}
    unique_alerts = set()
    unique_signatures = set()
    flows = set()
    if os.path.exists(eve_file):
        with open(eve_file, 'r') as f:
            for line in f.readlines():
                parsed_line = json.loads(line)
                if parsed_line .get("event_type") == "flow":
                    flow_five_tuple = f"{parsed_line.get('src_ip', '')}:{parsed_line.get('src_port', '')} -> {parsed_line.get('dest_ip', '')}:{parsed_line.get('dest_port', '')} ({parsed_line.get('proto', '')})"
                    reversed_flow_five_tuple = f"{parsed_line.get('dest_ip', '')}:{parsed_line.get('dest_port', '')} -> {parsed_line.get('src_ip', '')}:{parsed_line.get('src_port', '')} ({parsed_line.get('proto', '')})"
                    flows.add(flow_five_tuple)
                    flows.add(reversed_flow_five_tuple)

                if parsed_line.get("event_type") == "alert":
                    flow_five_tuple = f"{parsed_line.get('src_ip', '')}:{parsed_line.get('src_port', '')} -> {parsed_line.get('dest_ip', '')}:{parsed_line.get('dest_port', '')} ({parsed_line.get('proto', '')})"

                    if flow_five_tuple not in alerts_already_seen:
                        alerts_already_seen[flow_five_tuple] = {}

                    alert_data = parsed_line.get("alert", {})
                    signature_key = f"{alert_data.get('gid', '')}:{alert_data.get('signature_id', '')}:{alert_data.get('rev', '')}"
                    if signature_key not in alerts_already_seen[flow_five_tuple]:
                        alerts_already_seen[flow_five_tuple][signature_key] = 1
                        unique_alerts.add(flow_five_tuple + " - " + signature_key)
                    else:
                        alerts_already_seen[flow_five_tuple][signature_key] += 1

                    if signature_key not in unique_signatures:
                        unique_signatures.add(signature_key)

    return flows, unique_alerts, unique_signatures

def parse_rx_log(path):
    rx_log_path = os.path.join(path, "rx_throughput.log")
    packets_rx = 0
    if os.path.exists(rx_log_path):
        with open(rx_log_path, 'r') as f:
            packets_rx = f.readlines()[-2].split()[0]
          
    return packets_rx

def parse_xdp_log(path):
    xdp_log_path = os.path.join(path, "sampling.log")
    packets_rx = 0
    if os.path.exists(xdp_log_path):
        with open(xdp_log_path, 'r') as f:
            for line in f.readlines():
                if "Total packets processed" in line:
                    packets_rx = line.split(":")[-1].strip()
          
    return packets_rx

def parse_pktgen_log(path):
    total_packets = 0
    for file in os.listdir(path):
        if file.endswith(".txt"):
            pktgen_log_path = os.path.join(path, file)
            packets_sent = 0
            if os.path.exists(pktgen_log_path):
                with open(pktgen_log_path, 'r') as f:
                    for line in f:
                        if "opackets" in line:
                            packets_sent = line.split(":")[1].strip()
                            break

                total_packets += int(packets_sent)
   
    return total_packets

def parse_trex_log(path):
    packets_sent = 0
    elephants_packets = 0
    mice_packets = 0
    
    trex_log_path = os.path.join(path, "trex.log")
    if os.path.exists(trex_log_path):
        with open(trex_log_path, 'r') as f:
            try:
                data = json.load(f)
                packets_sent = data["total"]["opackets"]
                elephants_packets = data["flow_stats"]["0"]["tx_pkts"]["total"]
                mice_packets = data["flow_stats"]["1"]["tx_pkts"]["total"]
            except json.JSONDecodeError:
                print(f"Error decoding JSON from {trex_log_path}")

    return int(packets_sent), int(elephants_packets), int(mice_packets)


def process_baseline(input_folder, parsed_results):
    baseline_folder = os.path.join(input_folder, "baseline")
    if os.path.isdir(baseline_folder):
        strategy = "baseline"
        if strategy not in parsed_results:
            parsed_results[strategy] = {}
        
        packets, alerts = parse_suricata_log(baseline_folder)
        total_packets, drops = parse_stats_log(baseline_folder)
        flows, unique_alerts, unique_signatures = parse_eve_json(baseline_folder)

        result_loop = {
            "strategy": strategy,
            "packets": total_packets,
            "flows": flows,
            "alerts_count": alerts,
            "unique_signatures": unique_signatures,
            "unique_alerts": unique_alerts
        }
        parsed_results[strategy] = result_loop

def process_non_baseline(input_folder, mice_flows, cores,  parsed_results):
    core_num = cores.split("_")[0]
    cores_path = os.path.join(input_folder, cores)
    for strategy in os.listdir(cores_path):
        strategy_path = os.path.join(cores_path, strategy)
        if os.path.isdir(strategy_path):
            if mice_flows not in parsed_results:
                parsed_results[mice_flows] = {}
            
            if core_num not in parsed_results[mice_flows]:
                parsed_results[mice_flows][core_num] = {}

            if strategy not in parsed_results[mice_flows][core_num]:
                parsed_results[mice_flows][core_num][strategy] = []
            
            for loop_folder in os.listdir(strategy_path):
                folder_path = os.path.join(strategy_path, loop_folder)
                
                trex_tx_packets, trex_elephants_packets, trex_mice_packets = parse_trex_log(folder_path)
                total_tx_packets = parse_pktgen_log(folder_path)
                if trex_tx_packets > 0:
                    total_tx_packets += trex_tx_packets
                
                rx_packets = parse_rx_log(folder_path)
                packets, alerts = parse_suricata_log(folder_path)
                packets_rx_by_suricata, drops = parse_stats_log(folder_path)
                flows, unique_alerts, unique_signatures = parse_eve_json(folder_path)
                if "flow_sample" in strategy:
                    rx_packets = parse_xdp_log(folder_path)
                else:
                    rx_packets = parse_rx_log(folder_path)

                
                result_loop = {
                    "strategy": strategy,
                    "tx_packets": total_tx_packets,
                    "rx_packets": rx_packets,
                    "packets_rx_by_suricata": packets_rx_by_suricata,
                    "drops": drops,
                    "flows": flows,
                    "alerts_count": alerts,
                    "unique_signatures": unique_signatures,
                    "unique_alerts": unique_alerts
                }
                parsed_results[mice_flows][core_num][strategy].append(result_loop)
             
def parse_folders(input_folder):
    parsed_results = {}
    for mice_flows in os.listdir(input_folder):
        if mice_flows == "baseline":
            process_baseline(input_folder, parsed_results)
        else:
            cores_folder = os.path.join(input_folder, mice_flows)
            for cores in os.listdir(cores_folder):
                process_non_baseline(cores_folder, mice_flows, cores, parsed_results)


    # Check alerts not in baseline strategy   
    baseline_signatures = parsed_results["baseline"]["unique_signatures"]
    baseline_alerts = parsed_results["baseline"]["unique_alerts"]
    if baseline_alerts:
        for mice_flows in sorted(parsed_results.keys()):
            if mice_flows != "baseline":
                for core_num in sorted(parsed_results[mice_flows].keys()):
                    for strategy in sorted(parsed_results[mice_flows][core_num].keys()):
                        non_baseline_alerts = parsed_results[mice_flows][core_num][strategy][0]["unique_alerts"]
                        non_baseline_signatures = parsed_results[mice_flows][core_num][strategy][0]["unique_signatures"]
                    
                        print("Mice flows:", mice_flows, "Cores Num: ", core_num ,"Strategy:", strategy)
                        print("Correct Alerts to Baseline:", len(non_baseline_alerts & baseline_alerts), " Missed Alerts:", len(baseline_alerts - non_baseline_alerts), "Additional Alerts:", len(non_baseline_alerts - baseline_alerts))
                        print("Correct Signatures to Baseline:", len(non_baseline_signatures & baseline_signatures), " Missed Signatures:", len(baseline_signatures - non_baseline_signatures))
                        print("MISSED SIGNATURES:", baseline_signatures - non_baseline_signatures)

                        print("Flows not in experiment:", len(parsed_results["baseline"]["flows"] - parsed_results[mice_flows][core_num][strategy][0]["flows"]))
                        
                        print("Packets TX:", parsed_results[mice_flows][core_num][strategy][0]["tx_packets"])
                        print("Packets RX:", parsed_results[mice_flows][core_num][strategy][0]["rx_packets"])
                        packets_not_rx_by_os = int(parsed_results[mice_flows][core_num][strategy][0]["tx_packets"]) - int(parsed_results[mice_flows][core_num][strategy][0]["rx_packets"]) 
                        packets_not_rx_by_os = 0 if packets_not_rx_by_os < 0 else packets_not_rx_by_os
                        print("Packets not RX by OS:", packets_not_rx_by_os)
                        print("Packets RX by Suricata:", parsed_results[mice_flows][core_num][strategy][0]["packets_rx_by_suricata"])

                        print(" Packets Processed by Suricata:", int(parsed_results[mice_flows][core_num][strategy][0]["packets_rx_by_suricata"]) - int(parsed_results[mice_flows][core_num][strategy][0]["drops"]))
                        print(" Packets dropped by Suricata:", parsed_results[mice_flows][core_num][strategy][0]["drops"])
                        percentage_packets_processed = (int(parsed_results[mice_flows][core_num][strategy][0]["packets_rx_by_suricata"]) - int(parsed_results[mice_flows][core_num][strategy][0]["drops"])) / int(parsed_results[mice_flows][core_num][strategy][0]["tx_packets"]) * 100
                        print(f" Percentage of Packets Processed by Suricata: {percentage_packets_processed:.2f}%")
                        print("--" * 30)

    return parsed_results


def plot_packets_rx_and_processed(parsed_results, output_folder):
    strategy_colors = {
        'flow_sample': 'blue',
        'random_sample': 'green',
        'priority_sample': 'red',
        'hash_sample': 'orange',
        'no_sample': 'purple',
    }
    
    for mice_flows in sorted(parsed_results.keys()):
        if mice_flows == "baseline":
            continue
        
        for core_num in sorted(parsed_results[mice_flows].keys()):
            fig, ax = plt.subplots(figsize=(10, 6))
            
            strategies = sorted(parsed_results[mice_flows][core_num].keys())
            x = np.arange(len(strategies))
            
            rx_percentages = []
            processed_percentages = []
            colors = []
            
            for strategy in strategies:
                data = parsed_results[mice_flows][core_num][strategy][0]
                tx_packets = int(data["tx_packets"])
                rx_packets = int(data["rx_packets"])
                packets_rx_by_suricata = int(data["packets_rx_by_suricata"])
                drops = int(data["drops"])
                
                if tx_packets > 0:
                    rx_percentage = (rx_packets / tx_packets) * 100
                    processed_percentage = ((packets_rx_by_suricata - drops) / tx_packets) * 100
                else:
                    rx_percentage = 0
                    processed_percentage = 0
                
                rx_percentages.append(rx_percentage)
                processed_percentages.append(processed_percentage)
                
                color = 'gray'
                for key in strategy_colors:
                    if key in strategy:
                        color = strategy_colors[key]
                        break
                colors.append(color)
            
            for i, strategy in enumerate(strategies):
                ax.plot(i, rx_percentages[i], 'o', color=colors[i], markersize=10, linestyle='--')
                ax.plot(i, processed_percentages[i], 's', color=colors[i], markersize=10)
            
            ax.plot([], [], 'o--', color='black', label='Packets RX by OS (%)')
            ax.plot([], [], 's-', color='black', label='Packets Processed by Suricata (%)')
            
            for key, color in strategy_colors.items():
                ax.plot([], [], 'o', color=color, label=key)
            
            ax.set_xlabel('Strategy')
            ax.set_ylabel('Percentage (%)')
            ax.set_title(f'Packets RX and Processed - Mice Flows: {mice_flows}, Cores: {core_num}')
            ax.set_xticks(x)
            ax.set_xticklabels(strategies, rotation=45, ha='right')
            ax.legend(loc='best')
            ax.set_ylim(0, 105)
            ax.grid(True, alpha=0.3)
            
            plt.tight_layout()
            
            os.makedirs(output_folder, exist_ok=True)
            output_path = os.path.join(output_folder, f'packets_rx_processed_{mice_flows}_{core_num}.png')
            plt.savefig(output_path)
            plt.close()


def main():
    parser = argparse.ArgumentParser(description='Process input and output folders')
    parser.add_argument('-i', '--input_folder', type=str, help='Path to input folder', required=True)
    parser.add_argument('-o', '--output_folder', type=str, help='Path to output folder', required=True)

    args = parser.parse_args()
    parsed_results = parse_folders(args.input_folder)
    plot_packets_rx_and_processed(parsed_results, args.output_folder)

if __name__ == '__main__':
    main()