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

PKT_SIZE=1518

BASE_DST_IP="192.168.0.0"
BASE_SRC_IP ="172.16.0.0"

START_PORT = 20
END_PORT = 65535

class FlowGen(object):
    def __init__(self, file_with_flows, flow_stats="fs"):
        self.flow_stats = flow_stats
        self.flows, self.amt_packets, self.total_bytes = self.__load_flows_from_file(file_with_flows)

    def __load_flows_from_file(self, distribution_file):
        flows = {}
        amt_flows = 0
        amt_packets = 0
        total_bytes = 0
        with open(distribution_file, 'r') as f:
            for line in f:
                line = line.strip()
                if line:
                    num_packets, num_bytes = map(int, line.split(','))
                    key = (num_packets, num_bytes)
                    flows[key] = flows.get(key, 0) + 1
                    amt_flows += 1
                    amt_packets += num_packets
                    total_bytes += num_bytes

        print("Unique flows loaded from file: %d, total flows: %d, total packets: %d, total bytes: %d" % (len(flows), amt_flows, amt_packets, total_bytes))
       
        return flows, amt_packets, total_bytes
    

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

    
    def __create_flow(self, stl_flow, vm, protocol, rate, pkt_size=0, isg=0):
        base_pkt_len = len(Ether()/IP()/TCP()) if protocol == "tcp" else len(Ether()/IP()/UDP())
            
        payload_data_len = max(0, pkt_size - base_pkt_len - 4)
        payload = ''.join(random.choices(string.ascii_letters, k=payload_data_len))

        if protocol == "tcp":
            pkt = Ether()/IP(dst=BASE_DST_IP)/TCP(sport=START_PORT, dport=START_PORT)/payload
        else:
            pkt = Ether()/IP(dst=BASE_DST_IP)/UDP(sport=START_PORT, dport=START_PORT)/payload

        return STLStream(packet=STLPktBuilder(pkt=pkt, vm=vm), mode=STLTXCont(percentage = rate), isg=isg, flow_stats=stl_flow)


    def get_flows(self, pg_id=0):
        if self.flow_stats == 'no-fs':
            stl_flow = None
        elif self.flow_stats == 'fs':
            stl_flow = STLFlowStats(pg_id=pg_id)
        elif self.flow_stats == 'fsl':
            stl_flow = STLFlowLatencyStats(pg_id=pg_id)
        else:
            raise Exception("FLOW '%s' not available" % self.flow_stats)
        
        final_flows = []
        for range_ in self.__create_range_for_flows():
            vm_var = STLVM()
            # print(f"Port max: {range_['max_port']}, port max size in bytes {getsizeof(range_['max_port'])}")
            vm_var.tuple_var(ip_min=range_['ip_src'], ip_max=range_['ip_src'], port_min=range_['min_port'], port_max=range_['max_port'], name='tuple')
            vm_var.write(fv_name='tuple.ip', pkt_offset='IP.src')
            vm_var.write(fv_name='tuple.port', pkt_offset='TCP.sport')
            vm_var.fix_chksum()

            final_flows.append(self.__create_flow(stl_flow, vm_var, "tcp", rate=range_["rate"], pkt_size=range_["bytes_per_packet"]))
        
        return final_flows


def ramp_scenario(args):
    """Traffic scenario that ramps up from 1Gbps to 60Gbps, then bursts"""
    c = STLClient()
    try:
        start = time.time()
        flows_gen = FlowGen(args.flows_file)
        flows = flows_gen.get_flows()
        c.connect()
        c.reset(ports=[args.port])
        c.add_streams(flows, ports=[args.port])
        c.clear_stats()
        
        # Ramp up phase: 1, 2, 4, 8, 16, 32, 60 Gbps
        ramp_rates = [1, 2, 4, 8, 16, 32, 60]
        step_duration = 10
        
        print("\n=== RAMP UP PHASE ===")
        for rate in ramp_rates:
            print(f"Setting rate to {rate} Gbps for {step_duration}s")
            c.set_port_attr(ports=[args.port], promiscuous=True)
            c.start(ports=[args.port], mult=f"{rate}gbps", duration=step_duration)
            c.wait_on_traffic(ports=[args.port])
        
        # Drop to 1 Gbps
        print("\n=== BURST PHASE ===")
        print("Dropping to 1 Gbps")
        c.start(ports=[args.port], mult="1gbps", duration=5)
        c.wait_on_traffic(ports=[args.port])
        
        # Three bursts: 20, 40, 60 Gbps
        burst_rates = [20, 40, 60]
        burst_duration = 5
        for burst_rate in burst_rates:
            print(f"Burst to {burst_rate} Gbps for {burst_duration}s")
            c.start(ports=[args.port], mult=f"{burst_rate}gbps", duration=burst_duration)
            c.wait_on_traffic(ports=[args.port])

        print(f"Traffic generation completed in {time.time() - start} seconds")
        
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



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='TRex STL Ramp Scenario')
    parser.add_argument('-p', '--port', type=int, default=0, help='Port to send traffic')
    parser.add_argument('-f', '--flows_file', type=str, help='File containing flows')
    parser.add_argument('-l', '--log_file', type=str, help='Log File')
    
    args = parser.parse_args()
    print(f"Starting ramp scenario on port {args.port} from flows in {args.flows_file}")
    ramp_scenario(args)