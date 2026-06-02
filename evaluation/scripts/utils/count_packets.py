import sys

if len(sys.argv) != 2:
    print("Usage: python count_packets.py <file_path>")
    sys.exit(1)


with open(sys.argv[1], "r") as f:
    total_count = 0
    lines = f.readlines()
    for line in lines:
        if "Successful" in line:
            count = line.split(":")[1].strip()
            print(f"Successful packets: {count}")
            total_count += int(count)

print(f"Total successful packets: {total_count}")