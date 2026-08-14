import os
import json
import re


def parse_suricata_stats_log(path, name="stats.log"):
    total_alerts = 0
    total_packets = 0    
    total_drops = 0

    stats_log_path = os.path.join(path, name)
    if os.path.exists(stats_log_path):
        with open(stats_log_path, 'r') as f:
            lines = f.readlines()
            for line in reversed(lines):
                if "detect.alert" in line:
                    alerts_match = re.search(r'(\d+)$', line) # Search numbers
                    if alerts_match:
                        total_alerts = int(alerts_match.group(1))

                if "capture.kernel_drops" in line:
                    drops_match = re.search(r'(\d+)$', line)
                    if drops_match:
                        total_drops = int(drops_match.group(1))
                    
                if "capture.kernel_packets" in line:
                    total_processed_match = re.search(r'(\d+)$', line)
                    if total_processed_match:
                        total_packets = int(total_processed_match.group(1))

                    break
    
    return total_packets, total_drops, total_alerts

def parse_eve_json(path, name="eve.json"):
    eve_file = os.path.join(path, name)

    alerts_already_seen = {}
    unique_alerts = set()
    unique_signatures = set()
    if os.path.exists(eve_file):
        with open(eve_file, 'r') as f:
            for line in f.readlines():
                parsed_line = json.loads(line)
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

    return alerts_already_seen, unique_alerts, unique_signatures

def parse_rx_log(path, name="throughput.log"):
    rx_log_path = os.path.join(path, name)
    packets_rx = 0
    if os.path.exists(rx_log_path):
        with open(rx_log_path, 'r') as f:
            packets_rx = f.readlines()[-2].split()[0]
          
    return int(packets_rx)

def parse_xdp_log(path, name="sampling.log"):
    xdp_log_path = os.path.join(path, name)
    packets_rx = 0
    if os.path.exists(xdp_log_path):
        with open(xdp_log_path, 'r') as f:
            for line in reversed(f.readlines()):
                if "Total packets" in line:
                    packets_rx = line.split(":")[-1].strip()
                    break
          
    return int(packets_rx)

def parse_cctrack_stats_generic(path, name="cctrack_stats_generic"):
    cctrack_stats_path = os.path.join(path, name)
    packets_seen = 0
    packets_sampled = 0
    if os.path.exists(cctrack_stats_path):
        with open(cctrack_stats_path, 'r') as f:
            for line in reversed(f.readlines()):
                if "Tot Num Pkt" in line:
                    break

                split_line = line.split()
                packets_seen += int(split_line[1])
                packets_sampled += int(split_line[2])

    return packets_seen, packets_sampled

def parse_pf_ring_if_output(path, ifname="ens1f0np0"):
    total_packets = 0
    total_drops = 0

    if os.path.exists(path):
        for file in os.listdir(path):
            if ifname in file:
                with open(os.path.join(path, file), 'r') as f:
                    for line in f:
                        if "Tot Packets" in line:
                            total_packets += int(line.split(":")[-1].strip())

                        if "Tot Pkt Lost" in line:
                            total_drops += int(line.split(":")[-1].strip())

    return total_packets, total_drops

def parse_tcpreplay(path, name="tcpreplay_output.txt"):
    total_packets = 0
    tcpreplay_log_path = os.path.join(path, name)
    if os.path.exists(tcpreplay_log_path):
        with open(tcpreplay_log_path, 'r') as f:
            for line in f:
                if "Successful packets:" in line:
                    total_packets+= int(line.split(":")[1].strip())
   
    return total_packets

def parse_trex_log(path, name="trex.log"):
    packets_sent = 0
    trex_log_path = os.path.join(path, name)
    if os.path.exists(trex_log_path):
        with open(trex_log_path, 'r') as f:
            try:
                data = json.load(f)
                packets_sent = data["total"]["opackets"]
            except json.JSONDecodeError:
                print(f"Error decoding JSON from {trex_log_path}")

    return int(packets_sent)

def parse_cpu_usage_log(path, name="cpu_usage.log"):
    cpu_usage_list = []
    
    cpu_usage_path = os.path.join(path, name)
    if os.path.exists(cpu_usage_path):
        with open(cpu_usage_path, 'r') as f:
            content = f.read()
            try:
                data = json.loads(content)["sysstat"]["hosts"][0]
                if "statistics" in data:
                    stats = data["statistics"]
                    for data_dict in stats:
                        total_usage_per_timestamp = 0
                        for cpu_data in data_dict["cpu-load"]:
                            usage = 100 - cpu_data["idle"]
                            total_usage_per_timestamp += usage
                        cpu_usage_list.append(total_usage_per_timestamp / len(data_dict["cpu-load"]))
            except json.JSONDecodeError:
                cpu_usage_list = []
    
    return cpu_usage_list

def process_baseline(input_folder, parsed_results):
    baseline_folder = os.path.join(input_folder, "baseline")
    if os.path.isdir(baseline_folder):
        strategy = "baseline"
        if strategy not in parsed_results:
            parsed_results[strategy] = {}
        
        packets, drops, alerts_count = parse_suricata_stats_log(baseline_folder)
        alerts_already_seen, unique_alerts, unique_signatures = parse_eve_json(baseline_folder)

        result_loop = {
            "strategy": strategy,
            "packets": packets,
            "alerts_count": alerts_count,
            "alerts": alerts_already_seen,
            "unique_alerts": unique_alerts,
            "unique_signatures": unique_signatures
        }

        parsed_results[strategy] = result_loop

def process_non_baseline(input_folder, cores, parsed_results, folders_to_skip=None):
    cores = cores.split("_")[0]
    skip_for_core = folders_to_skip.get(cores, set()) if folders_to_skip else set()
    for strategy in os.listdir(input_folder):
        strategy_path = os.path.join(input_folder, strategy)
        if strategy in skip_for_core:
            continue
        if os.path.isdir(strategy_path): 
            if cores not in parsed_results:
                parsed_results[cores] = {}

            if strategy not in parsed_results[cores]:
                parsed_results[cores][strategy] = []
            
            for loop_folder in os.listdir(strategy_path):
                final_folder_path = os.path.join(strategy_path, loop_folder)
               
                background_tx = parse_trex_log(final_folder_path)
                total_tx_packets = parse_tcpreplay(final_folder_path)
                if background_tx > 0:
                    total_tx_packets += background_tx

                packets, drops, alerts_count = parse_suricata_stats_log(final_folder_path)
                alerts_already_seen, unique_alerts, unique_signatures = parse_eve_json(final_folder_path)
                cpu_usage_list = parse_cpu_usage_log(final_folder_path)

                #  Pkts RX by Suricata when using PF_RING are actually the sum of packets and drops
                packets_rx_by_suricata = packets if ("cctrack" not in strategy) and ("pfring" not in strategy) else packets + drops

                rx_packets = parse_rx_log(final_folder_path)
                if "no_sampling" in strategy:
                    rx_packets = packets_rx_by_suricata # Since there is no filtering, anythihng that didn't go to suricata as lost by the system
                if "no_sampling" not in strategy and "cctrack" not in strategy:
                    rx_packets = parse_xdp_log(final_folder_path) 

                result_loop = {
                    "strategy": strategy,
                    "tx_packets": total_tx_packets,
                    "rx_packets": rx_packets,
                    "packets_rx_by_suricata": packets_rx_by_suricata,
                    "drops": drops,
                    "alerts_count": alerts_count,
                    "alerts": alerts_already_seen,
                    "unique_alerts": unique_alerts,
                    "unique_signatures": unique_signatures,
                    "cpu_usage": cpu_usage_list
                }
                parsed_results[cores][strategy].append(result_loop)
             
def parse_folders(input_folder, parsed_results=None, folders_to_skip=None, parse_baseline=True):
    if parsed_results is None:
        parsed_results = {}

    if parse_baseline and "baseline" not in parsed_results:
        process_baseline(input_folder, parsed_results)

    for cores in os.listdir(input_folder):
        cores_folder = os.path.join(input_folder, cores)
        if not os.path.isdir(cores_folder):
            continue
        
        if cores == "baseline":
            continue

        print(f"Parsing results for {cores} cores in {cores_folder}...")
        process_non_baseline(cores_folder, cores, parsed_results, folders_to_skip=folders_to_skip)
    return parsed_results

def serialize_sets(obj):
    if isinstance(obj, set):
        return {"__type__": "set", "items": sorted(obj)}

    return obj

def save_json_results(parsed_results, output_folder):
    output_path = os.path.join(output_folder, "parsed_results.json")
    with open(output_path, 'w') as f:
        json.dump(parsed_results, f, indent=4, default=serialize_sets)

def deserialize_sets(obj):
    if isinstance(obj, dict) and obj.get("__type__") == "set":
        return set(obj.get("items", []))

    return obj

