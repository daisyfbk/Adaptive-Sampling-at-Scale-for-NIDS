#!/usr/bin/env python
import sys

sys.path.append("/opt/trex/v3.08/trex_client/interactive/trex/examples/stl/")

import argparse
import stl_path
from trex.stl.api import *

def send_pcap(args):
    client = STLClient()
    
    try:
        client.connect()
        client.reset(ports=[args.port])

        print(f"=== Starting TRex Client to send {args.pcap_file} on port {args.port} ===")
        speedup = 1000
        repeat_count = 700
        print(f"Speeding up traffic by {speedup}x and sending {repeat_count} times...")

        start = time.time()
        client.push_remote(args.pcap_file, args.port, speedup=speedup, count=repeat_count)
        client.wait_on_traffic(ports=[args.port])
        end = time.time()
        
        print(f"Successfully sent {args.pcap_file} on port {args.port} for {end - start} seconds")
        print("=== Finished TRex Client ===")

        stats = client.get_stats()
        if args.log_file:
            with open(args.log_file, 'w') as f:
                json.dump(stats, f, indent=2)
        else:
            print(json.dumps(stats['total'], indent=2))
        
    except STLError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        # Disconnect
        client.disconnect()

def main():
    parser = argparse.ArgumentParser(description="Send a PCAP file out of a TRex port for a specified duration at a certain rate")
    parser.add_argument('-p', '--port', type=int, default=0,
                        help='Port to send traffic on')
    parser.add_argument('--pcap_file', type=str, required=True,
                        help="Path to PCAP file")
    parser.add_argument('-l', '--log_file', type=str,
                        help='Optional JSON log file for stats output')
    
    args = parser.parse_args()
    send_pcap(args)

if __name__ == "__main__":
    main()
