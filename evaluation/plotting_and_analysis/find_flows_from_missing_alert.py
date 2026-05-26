import json
import argparse
from pathlib import Path



def parse_missed_alert_line(line):
    # Example expected format:
    # 10.0.0.1:12345 -> 10.0.0.2:80 (TCP)
    import re
    pattern = r"\s*(\S+):(\d+) -> (\S+):(\d+) \((\w+)\)"
    match = re.match(pattern, line)
    if match:
        src_ip, src_port, dst_ip, dst_port, proto = match.groups()
        return src_ip, int(src_port), dst_ip, int(dst_port), proto
    return None

def main(eve_file, txt_file):
    # 1. Read all missed alerts and build a dict of flows
    flows = {}
    missed_alert_lines = []
    with open(txt_file, 'r') as txt:
        for line in txt:
            parsed = parse_missed_alert_line(line.strip())
            if parsed:
                src_ip, src_port, dst_ip, dst_port, proto = parsed
                proto = proto.lower()
                forward_tuple = f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} ({proto})"
                reverse_tuple = f"{dst_ip}:{dst_port} -> {src_ip}:{src_port} ({proto})"
                flows.setdefault(forward_tuple, []).append(line.strip())
                flows.setdefault(reverse_tuple, []).append(line.strip())
                missed_alert_lines.append(line.strip())
            else:
                print(f"Could not parse line: {line.strip()}")

    # 2. Iterate over eve.json once, matching all flows
    matches = {alert: {'forward': [], 'reverse': []} for alert in missed_alert_lines}
    try:
        with open(eve_file, 'r') as f:
            for line_num, line in enumerate(f, 1):
                try:
                    event = json.loads(line)
                    if event.get('event_type') == 'flow' and 'flow' in event:
                        event_src_ip = event.get('src_ip', '')
                        event_src_port = event.get('src_port', '')
                        event_dst_ip = event.get('dest_ip', '')
                        event_dst_port = event.get('dest_port', '')
                        event_proto = event.get('proto', '').lower()
                        event_tuple = f"{event_src_ip}:{event_src_port} -> {event_dst_ip}:{event_dst_port} ({event_proto})"
                        if event_tuple in flows:
                            for alert_line in flows[event_tuple]:
                                if event_tuple.startswith(alert_line.split(':',1)[1].split('->')[0].strip()):
                                    matches[alert_line]['forward'].append({'line_num': line_num, 'event': event})
                                else:
                                    matches[alert_line]['reverse'].append({'line_num': line_num, 'event': event})
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        print(f"Error: File '{eve_file}' not found.")
        return

    # 3. Print results for each missed alert
    no_alert_and_no_flows = 0 
    for alert_line in missed_alert_lines:
        print(f"\nProcessing: {alert_line}")
        if matches[alert_line]['forward']:
            print(f"Found {len(matches[alert_line]['forward'])} forward flow(s):")
            for match in matches[alert_line]['forward']:
                print(f"\n[Line {match['line_num']}]")
                print(json.dumps(match['event'], indent=2))
        else:
            print("No forward flows found.")

        if matches[alert_line]['reverse']:
            print(f"\nFound {len(matches[alert_line]['reverse'])} reverse flow(s):")
            for match in matches[alert_line]['reverse']:
                print(f"\n[Line {match['line_num']}]")
                print(json.dumps(match['event'], indent=2))
            continue
        else:
            print("No reverse flows found.")

        no_alert_and_no_flows += 1

    print(f"\nTotal MISSED ALERT lines with no forward or reverse flows: {no_alert_and_no_flows}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Find flows for each MISSED ALERT line in a text file, searching in eve.json.'
    )
    parser.add_argument('-e', '--eve_file', help='Path to the eve.json file')
    parser.add_argument('-t', '--txt_file', help='Path to the text file with MISSED ALERT lines')
    args = parser.parse_args()
    main(args.eve_file, args.txt_file)
