import sys
import os

sys.path.append("/opt/trex/v3.08/trex_client/interactive/trex/examples/stl/")

import stl_path
from trex.stl.api import *
import argparse
import json

PKT_SIZE=1518

BASE_SRC_IP="172.16.0.0"
BASE_DST_IP="192.168.0.0"

START_PORT = 20
END_PORT = 65535

LINK_SPEED = 100 # Gbps

def main(args):
    c = STLClient()
   
    ipg_usec = 1
    count = 1
    try:
        c.connect()
        c.reset(ports=[args.port])

        
        d = c.push_remote(args.pcap_file, ipg_usec = ipg_usec, speedup = 1000, count = 50)  
        c.wait_on_traffic()
        stats = c.get_stats()
        if args.log_file:
            with open(args.log_file, 'w') as f:
                json.dump(stats['total'], f, indent=2)
        else:
            print(json.dumps(stats['total'], indent=2))
    except STLError as e:
        print(e)
    finally:
        c.disconnect()

   

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='TRex STL Client')

    parser.add_argument('-p', '--port', type=int, default=0, help='Port to send traffic')
    parser.add_argument('-d', '--duration', type=int, default=10, help='Duration of the test in seconds')
    parser.add_argument('-f', '--flows', type=int, default=10, help='Number of flows')
    parser.add_argument('-r', '--rate', type=str, default="1%", help='Define the rate in percentages of the link speed')
    parser.add_argument('--pcap_file', type=str, required=True, help='PCAP to send')
    parser.add_argument('-l', '--log_file', type=str, help='Log File')

    args = parser.parse_args()

    main(args)