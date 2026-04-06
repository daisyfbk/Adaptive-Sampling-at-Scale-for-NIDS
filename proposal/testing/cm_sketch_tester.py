from scapy.all import IP, TCP, sendp, Ether
import argparse


def main():
    parser = argparse.ArgumentParser(description='CM Sketch Tester')
    parser.add_argument('-i', '--interface', type=str, help='Network interface to use', required=True)
    args = parser.parse_args()
    interface = args.interface

    try:
        while True:
            # Get number of flows
            try:
                num_flows = int(input("Enter number of flows: "))
            except ValueError:
                print("Invalid input. Please enter a number.")
                continue
            
            # Send packets for each flow
            for i in range(num_flows):
                try:
                    src_port = 10000 + i
                    packet = Ether()/IP(src="8.8.8.8", dst="127.0.0.1")/TCP(sport=src_port, dport=80)
                    
                    print(f"Sending packet {i + 1}/{num_flows} from sport {src_port} via {interface}...")
                    sendp(packet, iface=interface, verbose=True)
                except Exception as e:
                    print(f"Error sending packet {i + 1}: {e}")
            
            print("All packets sent!")
    except KeyboardInterrupt:
        print("\nExiting...")

if __name__ == "__main__":
    main()