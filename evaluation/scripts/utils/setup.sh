#!/bin/bash

####
#
# Setup script for configuring the Suricata interface and RX NIC cores before running the experiment
#
#### 

if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <suricata_interface> <rx_nic_cores_num> <rx_nic_cores> <sampling_config_folder>"
    exit 1
fi

suricata_interface=$1
rx_nic_cores_num=$2
rx_nic_cores=$3

sudo ethtool -K $suricata_interface rxhash on ntuple on
sudo ethtool -A $suricata_interface rx off
sudo ethtool -C $suricata_interface adaptive-rx off adaptive-tx off rx-usecs 0 rx-frames 0
sudo ethtool -G $suricata_interface rx 8192
sudo ethtool -X $suricata_interface hfunc toeplitz
sudo ethtool -L $suricata_interface combined $rx_nic_cores_num
sudo set_irq_affinity_cpulist.sh $rx_nic_cores $suricata_interface
sudo ip link set $suricata_interface xdp off
sudo ip link set $suricata_interface promisc on