import json
import argparse
from pathlib import Path

def flows_and_their_alerts(eve_file, output_folder):
    flows = {}
    alerts = {}
    try:
        with open(eve_file, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)
                    flow_id = event.get('flow_id')
                    if event.get('event_type') == 'flow' and 'flow' in event:
                        flow = event['flow']
                        five_tuple = event.get('src_ip', '') + ':' + str(event.get('src_port', '')) + ' -> ' + event.get('dest_ip', '') + ':' + str(event.get('dest_port', '')) + ' (' + event.get('proto', '') + ')'
                        pkts_toserver = flow.get('pkts_toserver', 0)
                        pkts_toclient = flow.get('pkts_toclient', 0)
                        total_packets = pkts_toserver + pkts_toclient
                        flows[flow_id] = {
                            'five_tuple': five_tuple,
                            'total_packets': total_packets,
                            'pkts_toserver': pkts_toserver,
                            'pkts_toclient': pkts_toclient
                        }
                    elif event.get('event_type') == 'alert' and 'alert' in event:
                        if flow_id not in alerts:
                            alerts[flow_id] = [(event['alert'], event.get('flow'))]
                        else:
                            alerts[flow_id].append((event['alert'], event.get('flow')))
                        
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        print(f"Error: File '{eve_file}' not found.")
        return None
    
    output_file = Path(output_folder) / 'flows_and_their_alerts.txt'
    with open(output_file, 'w') as f:
        for alert_flow_id in alerts.keys():
            if alert_flow_id in flows:
                f.write(f"Flow ID: {alert_flow_id}\n")
                f.write(f"  Five Tuple: {flows[alert_flow_id].get('five_tuple', 'N/A')}\n")
                f.write(f"  Flow Data: {flows[alert_flow_id]}\n")
                for (alert, flow) in alerts[alert_flow_id]:
                    f.write(f"      Alert Data: {alert}\n")
                    f.write(f"      Alert Flow Data: {flow}\n")
                f.write("\n")
            else:
                f.write(f"Flow ID: {alert_flow_id}\n")
                f.write("  Flow Data: Not found\n")
                for (alert, flow) in alerts[alert_flow_id]:
                    f.write(f"  Alert Data: {alert}\n")
                f.write("\n")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Analyze flows and their alerts from eve.json')
    parser.add_argument('-e', '--eve_file', help='Path to the eve.json file')
    parser.add_argument('-o', '--output-folder', '-o', default='.', help='Output folder (default: current directory)')
    
    args = parser.parse_args()
    flows_and_their_alerts(args.eve_file, args.output_folder)

