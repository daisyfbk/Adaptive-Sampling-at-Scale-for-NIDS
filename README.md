# NIDS Sampling

This work proposes a new form of sampling for NIDS and evaluate it againast different strategies under different scenarios.

## Repository Structure

- **evaluation**: Folder containing the configuration files, rules and scripts to evaluate the different NIDS deployment/sampling strategies.
- **proposal**: Code for the new sampling proposal.
- **sampling**: Defaul sampling approaches: flow-packet sampling and queue-packet sampling.

## Dependencies

### Runing the experiments

eBPF, XDP, TREX, tcpreplay

> Watch for the mac_sec module for the mlnx_ib and openibd to work
	sudo dmesg | grep mlx5
	modinfo macsec
		sudo apt-get install linux-modules-extra-$(uname -r)

### Plotting and Analysis

### Flow Models

To run yourself and retrieve the moddled flow in folder evaluation/etc/modelled_flows, do the following:

- [flow_models](https://github.com/piotrjurkiewicz/flow-models) clone it to your machine. Also clone the AGH git repo linked.
- On that folder, subsitute


Changes to:
- fit.py
- generate.py

BRAS model, merge all pcaps with mergecap


Convert pcap
- nfpcapd -r ~/NFSDatasets/BRAS/BRAS_capture_network-transmission_1.pcap -w BRAS/
- mv nfcapd.20230* broken/
- nfdump -R broken/ -w all_flows.dump
HIst:
- python3 -m flow_models.hist -i  nfcapd -x length all_flows.dump -O length.csv
- WACTH OUT for FIRST LINE IF IT HAS ZERO THE FIT WONT owrk
Fit (custom):
- python3 ~/low-models/flow_models/fit.py  -i 2000 -U 10 -L 8 -y {packets,flows,octets} ../length.csv
- python3 flow-models/flow_models/generate.py -x length -s 10000 --seed 0 mixture > suricata_eval/etc/flows/10000_BRAS.txt

## Infra setup

## Running the code