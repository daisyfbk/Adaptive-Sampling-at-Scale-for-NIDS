import argparse
from pathlib import Path
import random

def filter_rules_by_protocol(input_file: str, output_file: str, protocol: str, percentage: float = 100) -> None:
    """
    Read a rules file and output a new file with rules matching the specified protocol.
    
    Args:
        input_file: Path to input rules file
        output_file: Path to output rules file
        protocol: Protocol to filter by (e.g., 'tcp', 'udp', 'icmp')
        percentage: Percentage of matching rules to include (0-100)
    """
    protocol_lower = protocol.lower()
    matching_rules = []
    other_lines = []
    
    with open(input_file, 'r') as infile:
        for line in infile:
            line = line.strip()
            # Skip empty lines and comments
            if not line or line.startswith('#'):
                other_lines.append(line)
                continue
            
            # Check if rule starts with "alert <protocol>"
            parts = line.split()
            if len(parts) >= 2 and parts[0].lower() == 'alert' and protocol_lower in parts[1].lower():
                matching_rules.append(line)
            else:
                other_lines.append(line)
    
    # Select a percentage of matching rules
    num_to_keep = int(len(matching_rules) * (percentage / 100))
    selected_rules = random.sample(matching_rules, num_to_keep)
    
    with open(output_file, 'w') as outfile:
        for line in other_lines + selected_rules:
            outfile.write(line + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Extract a subset of rules filtered by protocol and percentage'
    )
    parser.add_argument('-i', '--input_file', help='Input rules file')
    parser.add_argument('-o', '--output_file', help='Output rules file')
    parser.add_argument('-p', '--protocol', help='Protocol to filter by (tcp, udp, icmp, etc.)')
    parser.add_argument('--percentage', type=float, default=100, help='Percentage of rules to include (0-100)')
    
    args = parser.parse_args()
    filter_rules_by_protocol(args.input_file, args.output_file, args.protocol, args.percentage)
    print(f"Filtered rules written to {args.output_file}")