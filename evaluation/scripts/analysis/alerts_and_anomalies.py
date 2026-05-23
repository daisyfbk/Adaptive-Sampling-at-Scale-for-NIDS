import json
import argparse

def flows_alerts_anomalies(eve_file):
    flows_alerts_anomalies = {}
    try:
        with open(eve_file, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)
                    flow_id = event.get('flow_id')
                    if event.get('event_type') == 'anomaly':
                        if flow_id not in flows_alerts_anomalies:
                            flows_alerts_anomalies[flow_id] = {'alerts': False, 'anomalies': True}
                        else:
                            flows_alerts_anomalies[flow_id]['anomalies'] = True
                    elif event.get('event_type') == 'alert' and 'alert' in event:
                        if flow_id not in flows_alerts_anomalies:
                            flows_alerts_anomalies[flow_id] = {'alerts': True, 'anomalies': False}
                        else:
                            flows_alerts_anomalies[flow_id]['alerts'] = True
                        
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        print(f"Error: File '{eve_file}' not found.")
        return None
    

    flows_with_alerts_no_anomalies = {flow_id: data for flow_id, data in flows_alerts_anomalies.items() if data['alerts'] and not data['anomalies']}
    flows_with_anomalies_no_alerts = {flow_id: data for flow_id, data in flows_alerts_anomalies.items() if data['anomalies'] and not data['alerts']}
    flows_with_both_alerts_and_anomalies = {flow_id: data for flow_id, data in flows_alerts_anomalies.items() if data['alerts'] and data['anomalies']}

    print(list(flows_with_anomalies_no_alerts.keys())[:1])  # Print first 10 flow IDs with anomalies but no alerts
    print(f"Flows with alerts but no anomalies: {len(flows_with_alerts_no_anomalies)}")
    print(f"Flows with anomalies but no alerts: {len(flows_with_anomalies_no_alerts)}")
    print(f"Flows with both alerts and anomalies: {len(flows_with_both_alerts_and_anomalies)}")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Analyze flows and their alerts from eve.json')
    parser.add_argument('-e', '--eve_file', help='Path to the eve.json file')
    
    args = parser.parse_args()
    flows_alerts_anomalies(args.eve_file)

