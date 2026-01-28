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

BASE_SRC_IP="172.16.0.0"
BASE_DST_IP="192.168.0.0"

START_PORT = 20
END_PORT = 65535

class FlowGen(object):
  def __init__(self, protocol, flows):
    self.pg_id = 0
    self.flow_stats = "fs"
    self.protocol = protocol

    self.flow_list = []

    src_ip = BASE_SRC_IP
    remaining_flows = flows - 1
    for i in range(0, math.ceil(remaining_flows/(END_PORT - START_PORT))):
      src_ip = str(ipaddress.ip_address(src_ip) + i)
      self.flow_list.append({'ip_src': src_ip, 
                              'min_port': START_PORT, 
                                'max_port': min(START_PORT+remaining_flows, END_PORT)})

      remaining_flows-=(END_PORT - START_PORT)
      remaining_flows-=1 # Decrease one since TRex tuple is inclusive

  def create_flow(self, stl_flow, vm, pps=1, isg=0):
    base_pkt_len = len(Ether()/IP()/TCP()) if self.protocol == "tcp" else len(Ether()/IP()/UDP())
      
    payload_data_len = max(0, PKT_SIZE - base_pkt_len - 4)
    payload = ''.join(random.choices(string.ascii_letters, k=payload_data_len))

    if self.protocol == "tcp":
      pkt = Ether()/IP(src=BASE_SRC_IP, dst=BASE_DST_IP)/TCP(sport=START_PORT, dport=START_PORT)/payload
    else:
      pkt = Ether()/IP(src=BASE_SRC_IP, dst=BASE_DST_IP)/UDP(sport=START_PORT, dport=START_PORT)/payload

    return STLStream(packet=STLPktBuilder(pkt=pkt, vm=vm), mode=STLTXCont(pps=pps), isg=isg, flow_stats=stl_flow)


  def get_flows(self):
    if self.flow_stats == 'no-fs':
      stl_flow = None
    elif self.flow_stats == 'fs':
      stl_flow = STLFlowStats(pg_id=self.pg_id)
    elif self.flow_stats == 'fsl':
      stl_flow = STLFlowLatencyStats(pg_id=self.pg_id)
    else:
      raise Exception("FLOW '%s' not available" % self.flow_stats)

    final_flows = []
    for flow in self.flow_list:
      vm_var = STLVM()
      vm_var.tuple_var(ip_min=flow['ip_src'], ip_max=flow['ip_src'], port_min=flow['min_port'], port_max=flow['max_port'], name='tuple')
      vm_var.write(fv_name='tuple.ip', pkt_offset='IP.src')
      if self.protocol == "tcp":
        vm_var.write(fv_name='tuple.port', pkt_offset='TCP.sport')
      else:
        vm_var.write(fv_name='tuple.port', pkt_offset='UDP.sport')

      vm_var.fix_chksum()

      final_flows.append(self.create_flow(stl_flow, vm_var))
    return final_flows


def main(args):
  c = STLClient()
  try:
    flow_gen = FlowGen(args.protocol, args.flows)
    flows = flow_gen.get_flows()

    c.connect()
    c.reset(ports=[args.port])
    stream_ids = c.add_streams(flows, ports=[args.port])

    c.clear_stats()
    c.start(ports=[args.port], duration=args.duration, mult=args.rate)
    c.wait_on_traffic(ports = [args.port])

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
  parser.add_argument('-r', '--rate', type=str, default="1%", help='TRex style multiplier, preferably with link percentage format')
  parser.add_argument('-f', '--flows', type=int, default=1000, help='Number of flows')
  parser.add_argument('--protocol', type=str, choices=['tcp', 'udp'], default='tcp', help='Protocol type')
  parser.add_argument('-l', '--log_file', type=str,  help='Log File')
  
  args = parser.parse_args()

  main(args)