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
import time

BASE_DST_IP = "192.168.0.0"
BASE_SRC_IP = "172.16.0.0"

START_PORT = 20
END_PORT = 65535

RATE = 30


class FlowGen(object):
    def __init__(self, file_with_flows, flow_stats="fs", interval=None):
        self.flow_stats = flow_stats
        self.interval = interval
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

    def __create_range_for_streams(self, base_src_ip=BASE_SRC_IP):
        streams = []
        src_ip = base_src_ip
        start_port = START_PORT

        for flow_config in self.flows:
            packets_to_send, bytes_to_send = flow_config
            num_flows = self.flows[flow_config]
            bytes_per_packet = int(bytes_to_send / packets_to_send if packets_to_send > 0 else 0)

            if num_flows + start_port > END_PORT:
                i = 0
                while num_flows > 0:
                    flows_for_this_stream = min(num_flows, END_PORT - start_port)
                    streams.append({
                        'ip_src': src_ip,
                        'min_port': start_port,
                        'max_port': start_port + flows_for_this_stream - 1,
                        'rate': flows_for_this_stream * bytes_to_send * RATE / self.total_bytes,
                        'pkts_to_send': flows_for_this_stream * packets_to_send,
                        "bytes_per_packet": bytes_per_packet
                    })

                    num_flows -= flows_for_this_stream
                    src_ip = str(ipaddress.ip_address(src_ip) + i)
                    start_port = START_PORT
                    i += 1
            else:
                end_port = start_port + num_flows - 1
                streams.append({
                    'ip_src': src_ip,
                    'min_port': start_port,
                    'max_port': end_port,
                    'rate': num_flows * bytes_to_send * RATE / self.total_bytes,
                    'pkts_to_send': num_flows * packets_to_send,
                    "bytes_per_packet": bytes_per_packet
                })

                new_start = end_port + 1
                if new_start >= END_PORT:
                    src_ip = str(ipaddress.ip_address(src_ip) + 1)
                    start_port = START_PORT + (new_start - END_PORT)
                else:
                    start_port = new_start

        print("Total rate for all flows is %f%%" % (sum([s['rate'] for s in streams])))
        print("Biggest rate for a flow is %f%%" % (max([s['rate'] for s in streams])))
        return streams

    def __create_pkt(self, protocol, pkt_size=0):
        base_pkt_len = len(Ether() / IP() / TCP()) if protocol == "tcp" else len(Ether() / IP() / UDP())

        payload_data_len = max(0, pkt_size - base_pkt_len - 4)
        payload = ''.join(random.choices(string.ascii_letters, k=payload_data_len))

        if protocol == "tcp":
            pkt = Ether() / IP(dst=BASE_DST_IP) / TCP(sport=START_PORT, dport=START_PORT) / payload
        else:
            pkt = Ether() / IP(dst=BASE_DST_IP) / UDP(sport=START_PORT, dport=START_PORT) / payload

        return pkt

    def get_normal_streams(self):
        final_flows = []
        for range_ in self.__create_range_for_streams():
            vm_var = STLVM()
            vm_var.tuple_var(ip_min=range_['ip_src'], ip_max=range_['ip_src'], port_min=range_['min_port'], port_max=range_['max_port'], name='tuple')
            vm_var.write(fv_name='tuple.ip', pkt_offset='IP.src')
            vm_var.write(fv_name='tuple.port', pkt_offset='TCP.sport')
            vm_var.fix_chksum()

            pkt = self.__create_pkt("tcp", pkt_size=range_["bytes_per_packet"])
            stream = STLStream(packet=STLPktBuilder(pkt=pkt, vm=vm_var), 
                               mode=STLTXCont(percentage = range_["rate"])
                               )
            final_flows.append(stream)

        return final_flows

    def get_ramp_up_streams(self, base_src_ip, duration, percentage):
        ranges = self.__create_range_for_streams(base_src_ip)
        streams_per_sec = len(ranges) / duration
        percent_per_stream = (percentage / duration) / streams_per_sec

        counter, isg = 0, 0  # in usec
        streams = []
        for range_ in ranges:
            vm_var = STLVM()
            vm_var.tuple_var(ip_min=range_['ip_src'], ip_max=range_['ip_src'], port_min=range_['min_port'], port_max=range_['max_port'], name='tuple')
            vm_var.write(fv_name='tuple.ip', pkt_offset='IP.src')
            vm_var.write(fv_name='tuple.port', pkt_offset='TCP.sport')
            vm_var.fix_chksum()

            pkt = self.__create_pkt("tcp", pkt_size=range_["bytes_per_packet"])
            stream = STLStream(
                packet=STLPktBuilder(pkt=pkt, vm=vm_var),
                mode=STLTXCont(percentage=percent_per_stream),
                isg=isg
            )
            streams.append(stream)

            if counter >= streams_per_sec:
                isg += 1_000_000  # Increase 1 second in usec
                counter = 0
            counter += 1

        return streams

    def get_streams_within(self, base_src_ip, percentage, delay=0):
        ranges = self.__create_range_for_streams(base_src_ip)
        percent_per_stream = percentage / len(ranges)
        streams = []

        for range_ in ranges:
            vm_var = STLVM()
            vm_var.tuple_var(ip_min=range_['ip_src'], ip_max=range_['ip_src'], port_min=range_['min_port'], port_max=range_['max_port'], name='tuple')
            vm_var.write(fv_name='tuple.ip', pkt_offset='IP.src')
            vm_var.write(fv_name='tuple.port', pkt_offset='TCP.sport')
            vm_var.fix_chksum()

            pkt = self.__create_pkt("tcp", pkt_size=range_["bytes_per_packet"])
            stream = STLStream(
                packet=STLPktBuilder(pkt=pkt, vm=vm_var),
                mode=STLTXCont(percentage=percent_per_stream),
                isg=delay * 1_000_000
            )
            streams.append(stream)

        return streams


def run_normal(args):
    """Normal continuous traffic generation."""
    c = STLClient()
    try:
        print("=== Starting TRex Client (Normal Mode) ===")

        flows_gen = FlowGen(args.flows_file)
        flows = flows_gen.get_flows()
        c.connect()
        c.reset(ports=[args.port])
        c.add_streams(flows, ports=[args.port])
        c.clear_stats()

        start = time.time()
        c.start(ports=[args.port], duration=args.duration)
        c.wait_on_traffic(ports=[args.port])
        print(f"Traffic generation completed in {time.time() - start} seconds")
        print("=== Finished TRex Client ===")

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


def run_complex(args):
    """Traffic scenario that ramps up from 1Gbps to 60Gbps, then bursts."""
    c = STLClient()
    try:
        c.connect()
        c.reset(ports=[args.port])
        c.clear_stats()

        flows_gen = FlowGen(args.flows_file)
        continous_flows = flows_gen.get_ramp_up_streams("172.16.0.0", duration=30, percentage=10)
        baseline_flow = flows_gen.get_streams("172.26.0.0", percentage=1)

        burst_rate = [1, 3, 6]
        duration = 5
        burst_flows = []
        for idx, rate in enumerate(burst_rate):
            burst_flows.append(flows_gen.get_streams("172.30.0.0", percentage=rate, delay=idx * duration))

        print("\n=== CONTINUOUS PHASE ===")
        continous_ids = c.add_streams(continous_flows, ports=[args.port])
        print(f"Added {len(continous_flows)} continuous streams")
        start = time.time()
        c.start(ports=[args.port], duration=30)
        c.wait_on_traffic(ports=[args.port])

        print("Dropping to 1 Gbps")
        c.start(ports=[args.port], mult="1gbps", duration=10)
        c.wait_on_traffic(ports=[args.port])
        c.remove_streams(continous_ids, ports=[args.port])

        print("\n=== BURST PHASE ===")
        c.add_streams(baseline_flow, ports=[args.port])
        for burst in burst_flows:
            c.add_streams(burst, ports=[args.port])

        c.start(ports=[args.port], duration=20)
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
    parser = argparse.ArgumentParser(description='TRex STL Client')

    parser.add_argument('-m', '--mode', type=str, choices=['normal', 'complex'], default='normal',
                        help='Traffic generation mode: "normal" for continuous traffic, "complex" for ramp-up + burst scenario')
    parser.add_argument('-p', '--port', type=int, default=0, help='Port to send traffic')
    parser.add_argument('-d', '--duration', type=int, default=10, help='Duration of the test in seconds (normal mode only)')
    parser.add_argument('-f', '--flows_file', type=str, required=True, help='File containing flows')
    parser.add_argument('-l', '--log_file', type=str, help='Log File')

    args = parser.parse_args()

    if args.mode == 'normal':
        print(f"Starting normal traffic on port {args.port} for {args.duration} seconds from flows in {args.flows_file}")
        run_normal(args)
    elif args.mode == 'complex':
        print(f"Starting complex ramp scenario on port {args.port} from flows in {args.flows_file}")
        run_complex(args)