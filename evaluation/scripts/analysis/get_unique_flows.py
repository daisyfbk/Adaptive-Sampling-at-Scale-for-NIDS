import json
import sys
from pathlib import Path


def find_biggest_flow(eve_file):
    unique_flows = set()
    
    try:
        with open(eve_file, 'r') as f:
            for line in f:
                try:
                    event = json.loads(line)
                    
                    if event.get('event_type') == 'flow':
                        five_tuple = event.get('src_ip'), event.get('src_port'), event.get('dest_ip'), event.get('dest_port'), event.get('proto')
                        if five_tuple not in unique_flows:
                            unique_flows.add(five_tuple)

                        
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        print(f"Error: File '{eve_file}' not found.")
        return None
    
    print(f"Total unique flows found: {len(unique_flows)}")


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python find_biggest_flow.py <eve.json>")
        sys.exit(1)
    
    eve_file = sys.argv[1]
    find_biggest_flow(eve_file)