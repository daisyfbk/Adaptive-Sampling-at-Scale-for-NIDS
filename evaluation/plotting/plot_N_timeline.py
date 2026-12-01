#!/usr/bin/env python3
"""
Process sampling.log files and plot packets_to_sample values over time.
Reads all loop_N folders from an input directory, creates individual plots,
generates an average plot, and combines it with throughput data from a CSV file.

X-axis: seconds (0-60)
Y-axis: packets_to_sample values (logarithmic scale) and throughput (Gbps)
Each value is sampled at 0.125 second intervals.
"""

import re
import matplotlib.pyplot as plt
import argparse
import sys
from pathlib import Path
import numpy as np

# Set global font size
plt.rcParams.update({'font.size': 16})

def extract_packets_to_sample(log_file):
    """
    Extract packets_to_sample values from the log file.
    Returns a list of values in order.
    """
    values = []
    
    try:
        with open(log_file, 'r') as f:
            for line in f:
                # Look for lines with "(Outcome) Updated packets_to_sample for the next window: "
                if "(Outcome) Updated packets_to_sample for the next window:" in line:
                    # Extract the number at the end of the line
                    match = re.search(r':\s*(\d+)\s*$', line)
                    if match:
                        value = int(match.group(1))
                        values.append(value)
    except FileNotFoundError:
        print(f"Warning: File not found: {log_file}")
        return None
    
    return values

def parse_csv_file(csv_file):
    """
    Parse CSV file with throughput data.
    Format: time_in_seconds,throughput_in_gbps
    Returns two lists: time_values and throughput_values
    """
    time_values = []
    throughput_values = []
    
    try:
        with open(csv_file, 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                try:
                    parts = line.split(',')
                    time_val = float(parts[0])
                    throughput_val = float(parts[1])
                    time_values.append(time_val)
                    throughput_values.append(throughput_val)
                except (ValueError, IndexError):
                    print(f"Warning: Skipping invalid line in CSV: {line}")
                    continue
    except FileNotFoundError:
        print(f"Warning: CSV file not found: {csv_file}")
        return None, None
    
    return time_values, throughput_values

def create_plot(values, output_file, title):
    """
    Create a matplotlib plot with the packets_to_sample values.
    X-axis: seconds (0-60)
    Y-axis: packets_to_sample values (logarithmic scale)
    Each value is at 0.125 second intervals.
    """
    if not values or len(values) == 0:
        print(f"Warning: No values to plot for {output_file}")
        return False
    
    # Calculate time for each value (0.125 seconds apart)
    time_interval = 0.125
    time_values = [i * time_interval for i in range(len(values))]
    
    # Create the plot
    plt.figure(figsize=(12, 6))
    plt.plot(time_values, values, linestyle='-', linewidth=2.5, markersize=5, alpha=0.7, color='red')
    
    # Set labels
    plt.xlabel('Time (seconds)')
    plt.ylabel(r'$N$')
    
    
    # Set logarithmic scale for Y-axis
    plt.yscale('log')
    
    # Set x-axis limits to 60 seconds
    plt.xlim(0, 60)
    
    # Add grid for better readability
    plt.grid(True, alpha=0.3, which='both')
    
    # Tight layout
    plt.tight_layout()
    
    # Save
    plt.savefig(output_file, dpi=400, bbox_inches='tight')
    plt.close()
    
    # Print statistics
    print(f"\n  Plot saved: {output_file}")
    print(f"  Total samples: {len(values)}")
    print(f"  Time range: 0 - {time_values[-1]:.3f} seconds")
    print(f"  Min value: {min(values)}")
    print(f"  Max value: {max(values)}")
    print(f"  Average: {sum(values) / len(values):.2f}")
    
    return True

def create_combined_plot(loop_data, csv_time, csv_throughput, output_file):
    """
    Create a combined figure with two subplots:
    - Top: Throughput from CSV file
    - Bottom: Average packets_to_sample from logs
    Both span 0-60 seconds on X-axis.
    """
    if not loop_data:
        print("Error: No loop data!")
        return False
    
    # Find minimum length for loop data
    min_length = min(len(values) for values in loop_data.values())
    
    # Truncate all arrays to the minimum length
    truncated_data = {loop_num: values[:min_length] 
                      for loop_num, values in loop_data.items()}
    
    # Calculate average for packets_to_sample
    values_array = np.array(list(truncated_data.values()))
    average_values = np.mean(values_array, axis=0).tolist()
    
    # Time values for packets_to_sample
    time_interval = 0.125
    pkt_time_values = [i * time_interval for i in range(len(average_values))]
    
    # Create figure with two subplots (larger size)
    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(14, 10))
    
    # Top plot: Throughput from CSV
    if csv_time and csv_throughput:
        ax1.plot(csv_time, csv_throughput, linestyle='-', linewidth=2.5, alpha=0.8, color='blue')
        ax1.set_ylabel('Gbps')
        ax1.set_xlim(0, 60)
        ax1.grid(True, alpha=0.3)
    
    # Bottom plot: Average packets_to_sample
    # Plot individual runs with low opacity
    for loop_num, values in truncated_data.items():
        ax2.plot(pkt_time_values, values, linewidth=0.8, alpha=0.3, color='gray')
    
    # Plot average with higher visibility
    ax2.plot(pkt_time_values, average_values, linestyle='-', linewidth=2.5, alpha=0.9, color='red', label='Average')
    
    ax2.set_xlabel('Time (seconds)')
    ax2.set_ylabel(r'$N$')
    ax2.set_yscale('log')
    ax2.set_xlim(0, 60)
    ax2.grid(True, alpha=0.3, which='both')
    ax2.legend(fontsize=14)
    
    # Tight layout
    plt.tight_layout()
    
    # Save
    plt.savefig(output_file, dpi=400, bbox_inches='tight')
    plt.close()
    
    print(f"\nCombined plot saved: {output_file}")
    return True

def process_input_folder(input_folder):
    """
    Find all loop_N folders in the input folder and extract values from their sampling.log files.
    Returns a dictionary with loop number as key and values list as value.
    """
    input_path = Path(input_folder)
    
    if not input_path.is_dir():
        print(f"Error: Input folder does not exist: {input_folder}")
        sys.exit(1)
    
    loop_data = {}
    
    # Find all loop_N folders
    for loop_folder in sorted(input_path.glob("loop_*")):
        if loop_folder.is_dir():
            # Extract loop number
            loop_name = loop_folder.name
            match = re.search(r'loop_(\d+)', loop_name)
            if match:
                loop_num = int(match.group(1))
                sampling_log = loop_folder / "sampling.log"
                
                if sampling_log.exists():
                    print(f"Processing {loop_name}...")
                    values = extract_packets_to_sample(str(sampling_log))
                    if values:
                        loop_data[loop_num] = values
                        print(f"  Extracted {len(values)} values")
                    else:
                        print(f"  Warning: No values extracted from {sampling_log}")
                else:
                    print(f"  Warning: sampling.log not found in {loop_folder}")
    
    return loop_data

def create_average_plot(loop_data, output_file):
    """
    Create a plot with average values across all loops.
    Handles different length arrays by truncating or padding.
    Y-axis uses logarithmic scale.
    X-axis: 0-60 seconds
    """
    if not loop_data:
        print("Error: No loop data to average!")
        return False
    
    # Find minimum length
    min_length = min(len(values) for values in loop_data.values())
    
    # Truncate all arrays to the minimum length
    truncated_data = {loop_num: values[:min_length] 
                      for loop_num, values in loop_data.items()}
    
    # Calculate average
    values_array = np.array(list(truncated_data.values()))
    average_values = np.mean(values_array, axis=0).tolist()
    
    # Create the plot
    time_interval = 0.125
    time_values = [i * time_interval for i in range(len(average_values))]
    
    plt.figure(figsize=(14, 6))
    
    # Plot individual runs with low opacity
    for loop_num, values in truncated_data.items():
        plt.plot(time_values, values, linewidth=0.8, alpha=0.3, color='gray')
    
    # Plot average with higher visibility
    plt.plot(time_values, average_values, linestyle='-', linewidth=2.5, alpha=0.9, color='red', label='Average')
    
    # Set labels
    plt.xlabel('Time (seconds)')
    plt.ylabel(r'$N$')
    
    
    # Set logarithmic scale for Y-axis
    plt.yscale('log')
    
    # Set x-axis limits to 60 seconds
    plt.xlim(0, 60)
    
    # Add grid and legend
    plt.grid(True, alpha=0.3, which='both')
    plt.legend(fontsize=14)
    
    # Tight layout
    plt.tight_layout()
    
    # Save
    plt.savefig(output_file, dpi=400, bbox_inches='tight')
    plt.close()
    
    # Print statistics
    print(f"\nAverage plot saved: {output_file}")
    print(f"  Total samples: {len(average_values)}")
    print(f"  Time range: 0 - {time_values[-1]:.3f} seconds")
    print(f"  Min value: {min(average_values):.2f}")
    print(f"  Max value: {max(average_values):.2f}")
    print(f"  Average: {sum(average_values) / len(average_values):.2f}")
    
    return True

def main():
    parser = argparse.ArgumentParser(
        description='Process sampling.log files and plot packets_to_sample values over time.'
    )
    parser.add_argument('-i', '--input', 
                        dest='input_folder',
                        required=True,
                        help='Input folder containing loop_N subdirectories with sampling.log files')
    parser.add_argument('-o', '--output', 
                        dest='output_folder',
                        required=True,
                        help='Output folder where plots will be saved')
    parser.add_argument('-c', '--csv', 
                        help='CSV file with throughput data (time_in_seconds,throughput_in_gbps)',
                        default=None)
    
    args = parser.parse_args()
    
    input_folder = Path(args.input_folder)
    output_folder = Path(args.output_folder)
    csv_file = args.csv
    
    # Create output folder if it doesn't exist
    output_folder.mkdir(parents=True, exist_ok=True)
    
    print(f"Input folder: {input_folder}")
    print(f"Output folder: {output_folder}")
    if csv_file:
        print(f"CSV file: {csv_file}")
    print()
    
    # Process all loop folders
    loop_data = process_input_folder(input_folder)
    
    if not loop_data:
        print("Error: No loop data found!")
        sys.exit(1)
    
    print(f"\nTotal loops processed: {len(loop_data)}\n")
    
    # Create individual plots for each loop
    print("Creating individual plots...")
    for loop_num in sorted(loop_data.keys()):
        values = loop_data[loop_num]
        output_file = output_folder / f"loop_{loop_num}_packets_to_sample.png"
        title = f"Loop {loop_num}: packets_to_sample Over Time"
        create_plot(values, output_file, title)
    
    # Create average plot
    print("\nCreating average plot...")
    average_output = output_folder / "average_packets_to_sample.png"
    create_average_plot(loop_data, average_output)
    
    # Create combined plot if CSV file is provided
    if csv_file:
        print("\nProcessing CSV file...")
        csv_time, csv_throughput = parse_csv_file(csv_file)
        
        if csv_time and csv_throughput:
            print(f"  Extracted {len(csv_time)} throughput values")
            combined_output = output_folder / "combined_analysis.png"
            create_combined_plot(loop_data, csv_time, csv_throughput, combined_output)
        else:
            print("  Warning: Could not parse CSV file")
    
    print("\nDone!")

if __name__ == "__main__":
    main()
