import sys

sys.path.append("/opt/trex/v3.08/trex_client/interactive/trex/examples/stl/")

import stl_path
from trex.stl.api import *
import argparse
import math
import ipaddress
import json

PKT_SIZE=1518

BASE_SRC_IP="172.16.0.1"
MAX_SRC_IP="172.16.2.240"
BASE_DST_IP="192.168.0.1"
MAX_DST_IP="192.168.0.250"

START_PORT = 20
END_PORT = 65535

def create_vm (ip_src_range, ip_dst_range):
    if not ip_src_range and not ip_dst_range:
        return None

    vm = []
    if ip_src_range:
        vm += [STLVmFlowVar(name="src",
                            min_value = ip_src_range['start'],
                            max_value = ip_src_range['end'],
                            size = 4, op = "inc"),
                STLVmWrFlowVar(fv_name="src",pkt_offset = 26)
                ]

    if ip_dst_range:
        vm += [STLVmFlowVar(name="dst",
                            min_value = ip_dst_range['start'],
                            max_value = ip_dst_range['end'],
                            size = 4, op = "inc"),

                STLVmWrFlowVar(fv_name="dst",pkt_offset = 30)
                ]

    vm += [STLVmFixIpv4(offset = 14)]

    # vm += [STLVmFlowVar(name="sport",
    #                         min_value = 0,
    #                         max_value = 1,
    #                         size = 2, op = "inc"),

    #             STLVmWrFlowVar(fv_name="sport",pkt_offset = 34)]
    return vm



def main(args):
    c = STLClient()
    ip_src_range = {'start' : BASE_SRC_IP,'end': MAX_SRC_IP}
    ip_dst_range = {'start' : BASE_DST_IP,'end': MAX_DST_IP}
    
    # Parse rate from string (e.g., "1Gbps")
    rate_gbps = float(args.rate.replace('Gbps', '').replace('Mbps', '')) 
    if 'Mbps' in args.rate:
        rate_gbps /= 1000
    
    num_packets = 7
    avg_pkt_size = (4 * 54 + 3*1500)/ num_packets
    rate_bps = rate_gbps * 1e9
    pps_needed = rate_bps / (avg_pkt_size * 8)
    ipg_usec = (1e6 / pps_needed) if pps_needed > 0 else 10.0
    count = int(pps_needed * args.duration)
    speedup = 1 
    try:
        c.connect()
        c.reset(ports=[args.port])
        vm = create_vm(ip_src_range, ip_dst_range)                 
        d = c.push_pcap("/opt/trex/v3.08/astcp_flows.pcap", ipg_usec = ipg_usec, speedup = speedup, count = count, vm = vm)        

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

    if c.get_warnings():
        print("\n\n*** test had warnings ****\n\n")
        for w in c.get_warnings():
            print(w)

if __name__ == "__main__":
  parser = argparse.ArgumentParser(description='TRex STL Client')

  parser.add_argument('-p', '--port', type=int, default=0, help='Port to send traffic')
  parser.add_argument('-d', '--duration', type=int, default=10, help='Duration of the test in seconds')
  parser.add_argument('-r', '--rate', type=str, default="1Gbps", help='Gbps per second')
  parser.add_argument('-f', '--flows', type=int, default=10, help='Number of flows')
  parser.add_argument('-l', '--log_file', type=str,  help='Log File')
  
  args = parser.parse_args()

  main(args)