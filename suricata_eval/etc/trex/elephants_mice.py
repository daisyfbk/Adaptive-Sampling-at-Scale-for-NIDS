import sys

sys.path.append("/opt/trex/v3.08/trex_client/interactive/trex/examples/stl/")

import stl_path
from trex.stl.api import *
import argparse
import math
import ipaddress
import json
import string
import random

PKT_SIZE=1518

BASE_DST_IP="192.168.0.0"

START_PORT = 20
END_PORT = 65535

# MICE_PERCENT = 30
# ELEPHANT_PERCENT = 70

MICE_PERCENT = 5
ELEPHANT_PERCENT = 95

malicious_string = "MALICIOUS_PAYLOAD"

class FlowGen(object):
    def __init__(self, rate, flow_stats="fs"):
        self.base_rate = float(rate.split('%')[0] if '%' in rate else rate)
        self.flow_stats = flow_stats

    def __create_range_for_flows(self, num_flows, base_src_ip):
        flow_list = []
        src_ip = base_src_ip
        remaining_flows = num_flows - 1
        for i in range(0, math.ceil(remaining_flows/(END_PORT - START_PORT))):
            src_ip = str(ipaddress.ip_address(base_src_ip) + i)
            flow_list.append({'ip_src': src_ip, 
                                    'min_port': START_PORT, 
                                    'max_port': min(START_PORT + remaining_flows, END_PORT)})
            remaining_flows -= (END_PORT - START_PORT)
            remaining_flows -= 1
        return flow_list
    
    def __create_flow(self, stl_flow, vm, protocol, elephant=True, percentage=1, isg=0):
        base_pkt_len = len(Ether()/IP()/TCP()) if protocol == "tcp" else len(Ether()/IP()/UDP())
            
        if not elephant:
            payload_data_len = max(0, PKT_SIZE - base_pkt_len - len(malicious_string) - 4)
            payload = malicious_string + ''.join(random.choices(string.ascii_letters, k=payload_data_len))
        else:
            payload_data_len = max(0, PKT_SIZE - base_pkt_len - 4)
            payload = ''.join(random.choices(string.ascii_letters, k=payload_data_len))

        if protocol == "tcp":
            pkt = Ether()/IP(dst=BASE_DST_IP)/TCP(sport=START_PORT, dport=START_PORT)/payload
        else:
            pkt = Ether()/IP(dst=BASE_DST_IP)/UDP(sport=START_PORT, dport=START_PORT)/payload

        return STLStream(packet=STLPktBuilder(pkt=pkt, vm=vm), mode=STLTXCont(percentage=percentage), isg=isg, flow_stats=stl_flow)

    def get_flows(self, flows, base_src_ip, elephant=True, pg_id=0):
        if self.flow_stats == 'no-fs':
            stl_flow = None
        elif self.flow_stats == 'fs':
            stl_flow = STLFlowStats(pg_id=pg_id)
        elif self.flow_stats == 'fsl':
            stl_flow = STLFlowLatencyStats(pg_id=pg_id)
        else:
            raise Exception("FLOW '%s' not available" % self.flow_stats)
        
        final_flows = []
        if elephant:
            rate = float((self.base_rate * ELEPHANT_PERCENT) / 100)
        else:
            rate = float((self.base_rate * MICE_PERCENT) / 100)

        flow_ranges = self.__create_range_for_flows(flows, base_src_ip)
        num_flow_ranges = len(flow_ranges)
        rate_per_flow = rate / num_flow_ranges if num_flow_ranges > 0 else rate

        for range_ in flow_ranges:
            vm_var = STLVM()
            vm_var.tuple_var(ip_min=range_['ip_src'], ip_max=range_['ip_src'], port_min=range_['min_port'], port_max=range_['max_port'], name='tuple')
            vm_var.write(fv_name='tuple.ip', pkt_offset='IP.src')
            if elephant:
                vm_var.write(fv_name='tuple.port', pkt_offset='TCP.sport')
            else:
                vm_var.write(fv_name='tuple.port', pkt_offset='UDP.sport')
            vm_var.fix_chksum()
            final_flows.append(self.__create_flow(stl_flow, vm_var, "tcp" if elephant else "udp", elephant=elephant, percentage=rate_per_flow))
        
        return final_flows


def main(args):
    c = STLClient()
    try:
        flows_gen = FlowGen(args.rate)
        elephants_flows = flows_gen.get_flows(args.elephants, "172.16.0.0")
        mice_flows = flows_gen.get_flows(args.mice, "10.254.0.0", elephant=False, pg_id=1)
        c.connect()
        c.reset(ports=[args.port])
        flow_ids = c.add_streams(elephants_flows + mice_flows, ports=[args.port])
        c.clear_stats()
        c.start(ports=[args.port], duration=args.duration)
        c.wait_on_traffic(ports = [args.port])

        stats = c.get_stats()
        if args.log_file:
            with open(args.log_file, 'w') as f:
                json.dump(stats, f, indent=2)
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
    parser.add_argument('-r', '--rate', type=str, default="1%", help='TRex style multiplier, preferably with link percentage format')
    parser.add_argument('-e', '--elephants', type=int, default=10, help='Number of elephant flows')
    parser.add_argument('-m', '--mice', type=int, default=990, help='Number of mice flows')
    parser.add_argument('-l', '--log_file', type=str,  help='Log File')

    args = parser.parse_args()
    print(f"Starting to send elephant mice traffic with TRex on port {args.port} for {args.duration} seconds at rate {args.rate} with {args.elephants} elephant flows and {args.mice} mice flows")
    main(args)
    print("Finished sending elephant mice traffic with TRex")