import json
import argparse
from pathlib import Path


def find_flow_in_eve(eve_file, src_ip, src_port, dst_ip, dst_port, proto):
    """
    Search for a flow and its reverse in eve.json file.
    
    Args:
        eve_file: Path to eve.json file
        src_ip: Source IP address
        src_port: Source port
        dst_ip: Destination IP address
        dst_port: Destination port
        proto: Protocol (tcp, udp, etc.)
    """
    # Create forward and reverse flow tuple representations
    forward_tuple = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} ({proto.lower()})"
    reverse_tuple = f"{dst_ip}:{dst_port} -> {src_ip}:{src_port} ({proto.lower()})"
    
    print(f"Searching for flows:")
    print(f"  Forward: {forward_tuple}")
    print(f"  Reverse: {reverse_tuple}")
    print()
    
    matches = {'forward': [], 'reverse': []}
    
    try:
        with open(eve_file, 'r') as f:
            for line_num, line in enumerate(f, 1):
                try:
                    event = json.loads(line)
                    
                    # Only look for flow events
                    if event.get('event_type') == 'flow' and 'flow' in event:
                        event_src_ip = event.get('src_ip', '')
                        event_src_port = event.get('src_port', '')
                        event_dst_ip = event.get('dest_ip', '')
                        event_dst_port = event.get('dest_port', '')
                        event_proto = event.get('proto', '').lower()
                        
                        # Create tuple from event
                        event_tuple = f"{event_src_ip}:{event_src_port} -> {event_dst_ip}:{event_dst_port} ({event_proto})"
                        
                        # Check for forward match
                        if event_tuple == forward_tuple:
                            matches['forward'].append({
                                'line_num': line_num,
                                'event': event
                            })
                        # Check for reverse match
                        elif event_tuple == reverse_tuple:
                            matches['reverse'].append({
                                'line_num': line_num,
                                'event': event
                            })
                
                except json.JSONDecodeError:
                    continue
    
    except FileNotFoundError:
        print(f"Error: File '{eve_file}' not found.")
        return None
    
    # Print results
    if matches['forward']:
        print(f"Found {len(matches['forward'])} forward flow(s):")
        for match in matches['forward']:
            print(f"\n[Line {match['line_num']}]")
            print(json.dumps(match['event'], indent=2))
    else:
        print("No forward flows found.")
    
    if matches['reverse']:
        print(f"\nFound {len(matches['reverse'])} reverse flow(s):")
        for match in matches['reverse']:
            print(f"\n[Line {match['line_num']}]")
            print(json.dumps(match['event'], indent=2))
    else:
        print("No reverse flows found.")
    
    return matches


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Find a specific flow (and its reverse) in eve.json file'
    )
    parser.add_argument('eve_file', help='Path to the eve.json file')
    parser.add_argument('src_ip', help='Source IP address')
    parser.add_argument('src_port', type=int, help='Source port')
    parser.add_argument('dst_ip', help='Destination IP address')
    parser.add_argument('dst_port', type=int, help='Destination port')
    parser.add_argument('proto', help='Protocol (tcp, udp, icmp, etc.)')
    
    args = parser.parse_args()
    
    find_flow_in_eve(
        args.eve_file,
        args.src_ip,
        args.src_port,
        args.dst_ip,
        args.dst_port,
        args.proto
    )
