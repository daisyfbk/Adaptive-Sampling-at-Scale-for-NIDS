import sys
from tracemalloc import start

sys.path.append("/opt/trex/v3.08/trex_client/interactive/trex/examples/stl/")

import stl_path
from trex.stl.api import *
import argparse
import math
import ipaddress
import json
import string
import random
import time

BASE_DST_IP="192.168.0.0"
BASE_SRC_IP ="172.16.0.0"

START_PORT = 20
END_PORT = 65535

class FlowGen(object):
    def __init__(self, file_with_flows, flow_stats="fs"):
        self.flow_stats = flow_stats
        self.flows, self.amt_packets, self.total_bytes = self.__load_flows_from_file(file_with_flows)

    def __create_range_for_flows(self):
        streams = []
        src_ip = BASE_SRC_IP
        start_port = START_PORT
        end_port = START_PORT

        total_rate = 0

        for flow_config in self.flows:
            packets_to_send, bytes_to_send = flow_config
            bytes_per_packet = int(bytes_to_send / packets_to_send if packets_to_send > 0 else 0)
            if bytes_per_packet < 64:
                packets_to_send = math.ceil(bytes_to_send / 64)
            elif bytes_per_packet > 1522:
                packets_to_send = math.ceil(bytes_to_send / 1522)

            # print("Creating stream for flow config with %d packets and %d bytes where %d flow(s)" % (packets_to_send, bytes_to_send, self.flows[flow_config]))
            num_flows = self.flows[flow_config]
            if num_flows + start_port > END_PORT:
                i = 0
                while num_flows > 0:
                    streams.append({'ip_src': src_ip, 
                            'min_port': start_port, 
                            'max_port': min(start_port + num_flows, END_PORT),
                            'rate': bytes_to_send*60/self.total_bytes,
                            "bytes_per_packet": bytes_per_packet})

                    num_flows -= (END_PORT - start_port - 1)
                    src_ip = str(ipaddress.ip_address(src_ip) + i)
                    start_port = START_PORT
                    i+=1
            else:
                end_port = start_port + num_flows - 1
                streams.append({'ip_src': src_ip,
                        'min_port': start_port, 
                        'max_port': end_port,
                        'rate': bytes_to_send*60/self.total_bytes,
                        "bytes_per_packet": bytes_per_packet})
                total_rate += bytes_to_send*60/self.total_bytes

                new_start = end_port + 1
                if new_start >= END_PORT:
                    src_ip = str(ipaddress.ip_address(src_ip) + 1)
                    start_port = START_PORT
                else:
                    start_port = new_start     


        print("Total rate for all streams: %.10f" % total_rate)
        return streams


    def get_flows_with_bursts(self, pg_id=0):
        if self.flow_stats == 'no-fs':
            stl_flow = None
        elif self.flow_stats == 'fs':
            stl_flow = STLFlowStats(pg_id=pg_id)
        elif self.flow_stats == 'fsl':
            stl_flow = STLFlowLatencyStats(pg_id=pg_id)
        else:
            raise Exception("FLOW '%s' not available" % self.flow_stats)
        
        final_flows = []
        ramp_rates = [1, 2, 4, 8, 16, 32, 60]
        burst_rates = [20, 40, 60]
        step_duration = 10
        burst_duration = 5
        
        stream_id = 0
        current_isg = 0
        
        # Ramp up phase
        for rate in ramp_rates:
            for range_ in self.__create_range_for_flows():
                vm_var = STLVM()
                vm_var.tuple_var(ip_min=range_['ip_src'], ip_max=range_['ip_src'], 
                            port_min=range_['min_port'], port_max=range_['max_port'], name='tuple')
                vm_var.write(fv_name='tuple.ip', pkt_offset='IP.src')
                vm_var.write(fv_name='tuple.port', pkt_offset='TCP.sport')
                vm_var.fix_chksum()
                
                mode = STLMultiBurst(pkts_per_burst=int(rate * 1000), 
                                    ibg=step_duration * 1e6, 
                                    count=1)
                
                pkt = Ether()/IP(dst=BASE_DST_IP)/TCP(sport=START_PORT, dport=START_PORT)
                stream = STLStream(name=f"ramp_{stream_id}", packet=STLPktBuilder(pkt=pkt, vm=vm_var), 
                                mode=mode, isg=current_isg, flow_stats=stl_flow)
                final_flows.append(stream)
                stream_id += 1
            
            current_isg += step_duration * 1e6
        
        # Burst phase
        for burst_rate in burst_rates:
            for range_ in self.__create_range_for_flows():
                vm_var = STLVM()
                vm_var.tuple_var(ip_min=range_['ip_src'], ip_max=range_['ip_src'], 
                            port_min=range_['min_port'], port_max=range_['max_port'], name='tuple')
                vm_var.write(fv_name='tuple.ip', pkt_offset='IP.src')
                vm_var.write(fv_name='tuple.port', pkt_offset='TCP.sport')
                vm_var.fix_chksum()
                
                mode = STLMultiBurst(pkts_per_burst=int(burst_rate * 1000), 
                                    ibg=burst_duration * 1e6, 
                                    count=1)
                
                pkt = Ether()/IP(dst=BASE_DST_IP)/TCP(sport=START_PORT, dport=START_PORT)
                stream = STLStream(name=f"burst_{stream_id}", packet=STLPktBuilder(pkt=pkt, vm=vm_var), 
                                mode=mode, isg=current_isg, flow_stats=stl_flow)
                final_flows.append(stream)
                stream_id += 1
            
            current_isg += burst_duration * 1e6
        
        return final_flows


def main(args):
    c = STLClient()
    try:
        flows_gen = FlowGen(args.flows_file)
        flows = flows_gen.get_flows_with_bursts()
        c.connect()
        c.reset(ports=[args.port])
        c.add_streams(flows, ports=[args.port])
        c.clear_stats()
        
        total_duration = (10 * 7) + (5 * 3)  # Ramp up + burst durations
        print(f"Starting traffic for a total duration of {total_duration} seconds...")
        c.start(ports=[args.port], duration=total_duration)
        c.wait_on_traffic(ports=[args.port])
    finally:
        c.disconnect()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='TRex STL Ramp Scenario')
    parser.add_argument('-p', '--port', type=int, default=0, help='Port to send traffic')
    parser.add_argument('-f', '--flows_file', type=str, help='File containing flows')
    parser.add_argument('-l', '--log_file', type=str, help='Log File')
    
    args = parser.parse_args()
    print(f"Starting ramp scenario on port {args.port} from flows in {args.flows_file}")
    main(args)