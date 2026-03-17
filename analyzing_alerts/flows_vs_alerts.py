# This script compares network flows to alerts using pcap files.
#
# It processes Suricata eve.json files to extract flow and alert information, 
# classifies flows into elephant and mice based on volume or top K flows, counts critical alerts in each category, 
# and visualizes the relationship between the position of critical alerts in flows and flow sizes.

import argparse
import subprocess
import json
from pathlib import Path
import matplotlib.pyplot as plt



def get_unit_multiplier(unit):
    lower_case_unit = unit.lower()
    if lower_case_unit == "bytes":
        return 1
    elif lower_case_unit == "kb":
        return 1000
    elif lower_case_unit == "mb":
        return 1000 * 1000
    elif lower_case_unit == "gb":
        return 1000 * 1000 * 1000
    

def convert_proto_string_to_number(proto_str):
    if proto_str.lower() == "tcp":
        return 6
    elif proto_str.lower() == "udp":
        return 17
    else:
        return 0

def process_flow(flow):
    flow_id = flow.get("flow_id", "")
    flow_data = flow.get("flow", {})

    bytes_in_flow = flow_data.get("bytes_toserver", 0) + flow_data.get("bytes_toclient", 0)
    packets_in_flow = flow_data.get("pkts_toserver", 0) + flow_data.get("pkts_toclient", 0)

    return flow_id, bytes_in_flow, packets_in_flow


def process_alert(alert, alerts_already_seen, total_critical_alerts):
    flow_id = alert.get("flow_id", "")
    flow_data = alert.get("flow", {})
    if flow_id not in alerts_already_seen:
        alerts_already_seen[flow_id] = set()

    alert_data = alert.get("alert", {})
    if alert_data.get("severity", 0) == 1:
        total_critical_alerts += 1

    signature_key = alert_data.get("gid", "") + alert_data.get("signature_id", "") + alert_data.get("rev", "")
    if signature_key in alerts_already_seen[flow_id]:
        return None, None, None, signature_key, total_critical_alerts
    
    alerts_already_seen[flow_id].add(signature_key)
    pkts_toserver = flow_data.get("pkts_toserver", 0)
    pkts_toclient = flow_data.get("pkts_toclient", 0)

    packet_num_in_flow = pkts_toserver + pkts_toclient
    severity = alert_data.get("severity", "unknown")

    return flow_id, packet_num_in_flow, severity, signature_key, total_critical_alerts


def parse_suricata_eve(suricata_eve):
    total_alerts = 0
    total_critical_alerts = 0
    
    alerts = {}
    flows = {}
    for pcap_folder in suricata_eve.iterdir():
        if pcap_folder.is_dir():
            eve_file = pcap_folder / "eve.json"
            if eve_file.exists():
                alerts_already_seen = {}
                with open(eve_file, 'r') as f:
                    for line in f.readlines():
                        line_dict = json.loads(line)
                        if line_dict.get("event_type") == "alert":
                            total_alerts+=1
                            flow_id, packet_num_in_flow, severity, signature, total_critical_alerts = process_alert(line_dict, alerts_already_seen, total_critical_alerts)
                            if flow_id and flow_id not in alerts:
                                alerts[flow_id] = (packet_num_in_flow, severity)

                            if packet_num_in_flow and int(packet_num_in_flow) > 100:
                                print("Pcap folder:", pcap_folder)
                                print(f"Alert in flow {flow_id} at packet {packet_num_in_flow} with signature {signature} and severity {severity}")

                        elif line_dict.get("event_type") == "flow":
                            flow_id, bytes_in_flow, packets_in_flow = process_flow(line_dict)
                            if flow_id not in flows:
                                flows[flow_id] = (bytes_in_flow, packets_in_flow)
                                           
    print(f"Total (non-unique) alerts: {total_alerts}")
    print(f"Total (non-unique) CRITICAL alerts: {total_critical_alerts}")

    return flows, alerts


def classify_flows_by_volume(flows, percentage=99):
    """Classify flows into elephant and mice using Pareto's 99% rule."""
    elephant_flows = {}
    mice_flows = {}
    sorted_flows = sorted(flows.items(), key=lambda x: x[1][0], reverse=True)
    total_bytes = sum(flow[1][0] for flow in sorted_flows)
    cumulative_bytes = 0
    for i, (flow_id, (flow_bytes, flow_packets)) in enumerate(sorted_flows):
        cumulative_bytes += flow_bytes
        if cumulative_bytes >= (percentage/100.0) * total_bytes:
            elephant_flows = dict(sorted_flows[:i+1])
            mice_flows = dict(sorted_flows[i+1:])
            break
    
    return elephant_flows, mice_flows


def classify_flows(flows, top_k=10):
    elephant_flows = {}
    mice_flows = {}
    sorted_flows = sorted(flows.items(), key=lambda x: x[1][0], reverse=True)
    
    elephant_flows = dict(sorted_flows[:top_k])
    mice_flows = dict(sorted_flows[top_k:])
    
    return elephant_flows, mice_flows


def count_critical_alerts(elephant_flows, mice_flows):
    """Count critical alerts in elephant and mice flows."""
    critical_alerts = {"elephant_flows": [], "mice_flows": []}
    for elephant_flow, data in elephant_flows.items():
        if "severity" in data and data["severity"] == 1:
            critical_alerts["elephant_flows"].append((data["bytes"], data["pos_in_flow"]))
    for mice_flow, data in mice_flows.items():
        if  "severity" in data and data["severity"] == 1:
            critical_alerts["mice_flows"].append((data["bytes"],data["pos_in_flow"]))
    return critical_alerts


def plot_critical_pos_X_flow_size(critical_alerts, output_folder):
    elephant_sizes = [data[0] for data in critical_alerts["elephant_flows"]]
    elephant_positions = [data[1] for data in critical_alerts["elephant_flows"]]

    mice_sizes = [data[0] for data in critical_alerts["mice_flows"]]
    mice_positions = [data[1] for data in critical_alerts["mice_flows"]]

    plt.figure(figsize=(10, 6))
    plt.scatter(elephant_positions, elephant_sizes, color='red', label='Elephant Flows', alpha=0.7)
    plt.scatter(mice_positions, mice_sizes, color='blue', label='Mice Flows', alpha=0.7)
    plt.xlabel('Position of Alert in Flow (Packet Number)')
    plt.ylabel('Flow Size (Bytes)')
    plt.title('Critical Alerts: Position in Flow vs Flow Size')
    plt.legend()
    plt.grid()
    plt.show()
    plt.savefig(output_folder / "critical_alerts_pos_X_flow_size.png")



def main():
    parser = argparse.ArgumentParser(description='Compare network flows to alerts using pcap files')
    parser.add_argument('-s', '--suricata-eve', type=Path, required=True, help='Input folder for suricata eve files')
    parser.add_argument('-o', '--output-folder', type=Path, required=True, help='Output folder for results')
    
    args = parser.parse_args()
    args.output_folder.mkdir(parents=True, exist_ok=True)
    
    print(f"Input suricata eve folder: {args.suricata_eve}")

    flows, alerts = parse_suricata_eve(args.suricata_eve)
    print("-"*50)
  
    volume_classify = input("Classify flows into elephants by grabbing the top flows that make up P% of the total volume? (Y/N)? ")
    if volume_classify.lower() == "y":
        percentage = float(input("Enter percentage P (e.g., 99 for 99%): "))
        elephant_flows, mice_flows = classify_flows_by_volume(flows, percentage=percentage)
    else:
        top_k = int(input("Classify flows into elephants by grabbing the top K flows? Enter K: "))
        elephant_flows, mice_flows = classify_flows(flows, top_k=top_k)

    print("-"*50)
    print(f"\nElephant flows: {len(elephant_flows)} with total bytes: {sum(int(data[0]) for data in elephant_flows.values())}")
    print(f"Mice flows: {len(mice_flows)} with total bytes: {sum(int(data[0]) for data in mice_flows.values())}")

    for elephant_flow in elephant_flows:
        if elephant_flow in alerts:
            elephant_flows[elephant_flow] = {"bytes": elephant_flows[elephant_flow][0], "packets": elephant_flows[elephant_flow][1], "pos_in_flow": alerts[elephant_flow][0], "severity": alerts[elephant_flow][1]}
        else:
            elephant_flows[elephant_flow] = {"bytes": elephant_flows[elephant_flow][0], "packets": elephant_flows[elephant_flow][1], "pos_in_flow": None, "severity": None}
    for mouse_flow in mice_flows:
        if mouse_flow in alerts:
            mice_flows[mouse_flow] = {"bytes": mice_flows[mouse_flow][0], "packets": mice_flows[mouse_flow][1], "pos_in_flow": alerts[mouse_flow][0], "severity": alerts[mouse_flow][1]}
        else:
            mice_flows[mouse_flow] = {"bytes": mice_flows[mouse_flow][0], "packets": mice_flows[mouse_flow][1], "pos_in_flow": None, "severity": None}

    critical_alerts = count_critical_alerts(elephant_flows, mice_flows)
    print(f"Total (unique) critical alerts: {len(critical_alerts['elephant_flows']) + len(critical_alerts['mice_flows'])}")
    print(f"Critical alerts in elephant flows: {len(critical_alerts['elephant_flows'])}")
    print(f"Critical alerts in mice flows: {len(critical_alerts['mice_flows'])}")

    plot_critical_pos_X_flow_size(critical_alerts, args.output_folder)
    
if __name__ == '__main__':
    main()
