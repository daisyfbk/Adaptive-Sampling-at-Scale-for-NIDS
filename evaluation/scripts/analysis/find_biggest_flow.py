import json
import sys
from pathlib import Path


def find_biggest_flow(eve_file, n=20):
    flows = []
    total_packets_all = 0
    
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
                        total_packets_all += total_packets
                        
                        flows.append({
                            'event': event,
                            'total_packets': total_packets
                        })
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        print(f"Error: File '{eve_file}' not found.")
        return None
    
    if not flows:
        return None
    
    # Sort flows by packet count in descending order
    flows.sort(key=lambda x: x['total_packets'], reverse=True)
    top_n = flows[:n]
    
    # Calculate packet contribution percentages
    result = {
        'total_packets_all_flows': total_packets_all,
        'top_flows': []
    }
    
    for idx, flow_data in enumerate(top_n, 1):
        percentage = (flow_data['total_packets'] / total_packets_all * 100) if total_packets_all > 0 else 0
        result['top_flows'].append({
            'rank': idx,
            'total_packets': flow_data['total_packets'],
            'percentage_of_total': round(percentage, 2)
        })
    
    top_n_total = sum(f['total_packets'] for f in top_n)
    result['top_n_total_packets'] = top_n_total
    result['top_n_percentage_of_total'] = round((top_n_total / total_packets_all * 100) if total_packets_all > 0 else 0, 2)
    
    return result


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python find_biggest_flow.py <eve.json>")
        sys.exit(1)
    
    eve_file = sys.argv[1]
    result = find_biggest_flow(eve_file)
    
    if result:
        print(json.dumps(result, indent=2))
    else:
        print("No flow events found in the file.")
