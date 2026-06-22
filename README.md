# Dynamic Per-Flow Sampling for Signature-based NIDS

This work contains the source code for the proposal and the experiments for the paper: 

## Repository Structure

- **analyzing_alerts**: Contains the analysis of multiple datasets with Suricata to evaluate flow length and alert positions. More info on the folder's README.
- **baseline_strategies**: Default sampling approaches: flow-packet sampling and queue-packet sampling.
- **evaluation**: Folder containing the configuration files, rules, and scripts to evaluate the different NIDS deployment/sampling strategies.
- **proposal**: Code for the new dynamic per-flow sampling proposal.

## Proposal

The proposed method monitors CPU usage and packet drops from an existing Suricata deployment and adjusts the sampling rate for it.
Pass to it the interface Suricata is attached to, the folder where Suricata logs its outputs, and the CPU cores/threads pinned for Suricata.

To run it:
```bash
cd proposal

cargo build -r

sudo ./target/release/proposal -i <SURICATA_INTERFACE> -s <SURICATA_OUTPUT_FOLDER> -c <SURICATA_CORES_RANGE>
```

### Dependencies

- Rust
- eBPF and XDP with an interface that supports XDP_DRV mode.

## Experiments

### Dependencies and Quick Start

The experiments involved two machines: one with Suricata receiving network traffic and another that sends it.

For the Suricata machine, the following dependencies are required:
- [Suricata](https://suricata.io/download/) v8.0.x (later versions can probably be used without significant differences)
- eBPF and XDP with a NIC that supports XDP_DRV mode.

For the traffic generation machine:
- [TRex](https://trex-tgn.cisco.com/) v3.08
- [tcpreplay](https://tcpreplay.appneta.com/) 4.4.4 

Go to each machine and download the respective tools. For TRex, at the [end of this document](#trex), there is more information on how it was configured.

#### TX Machine Setup

Create a `~/trex_code/` folder in the TX machine, and within it, create a `pcap` folder, move `evaluation/scripts/trex/flows_from_file.py`, and each of the 4000000_*.txt file in the subfolders of `evaluation/etc/modelled_flows/` to the newly created `~/trex_code/flows/`.

[This drive folder](https://drive.google.com/drive/folders/16GSNiGF1-GUbwDU9qvuuyoewisaGlaQX?usp=sharing) contains the PCAPs used in the experiments. Download them and put in the `~/trex_code/pcaps/` folder on the TX machine.

#### TRex

For TRex we used only one interface while the other was a dummy (/etc/trex_cfg.yaml)
The main.sh starts both the server and calls the Python program (evaluation/scripts/trex/flows_from_files.py) that generates the flows created by the Flow Models section. It uses a full path to some TRex folders; if your installation folder was different, adjust it.

When running TRex, watch out for the mac_sec module for the mlnx_ib and openibd to work:
```bash
modinfo macsec
sudo apt-get install linux-modules-extra-$(uname -r) # If the previous command returns that the module was not found
```

#### Running

The `main.sh` connects both machines and starts the experiments. If your setup is similar to the one used for the experiments, read the main.sh file carefully. You need to change the value of certain paramters (username, ip, interfaces, etc), while for others you need to follow the described name (or change them in both the script and the infrastructure).

### Flow Models

The repo contains the flow model distributions in the folder `evaluation/etc/modelled_flows`. 

If you want to create your own models, do the following:

- Download [flow_models](https://github.com/piotrjurkiewicz/flow-models) and clone it to your machine. Also clone the AGH Git repo linked in that GitHub.
- In that folder, substitute `fit.py` and `generate.py` with the ones in `evaluation/etc/flows_models/change/`

The AGH is already done, simply pass the already calculated mixtures in our repo and generate the desired amount of unique flows (last command in the code section below).
For the BRAS, merge all PCAPs with mergecap, while for CICIDS Monday only use the pcap. For these (or other PCAPs), the following steps need to be performed:

```
nfpcapd -r ~/<PCAP_PATH>.pcap -w <OUTPUT>/
mv <NFCAPD_FILES> broken/
nfdump -R broken/ -w all_files.dump
python3 <FLOW_MODELS_CODE>/flow_models.hist -i  nfcapd -x length all_files.dump -O length.csv 
mkdir mixture
python3 <FLOW_MODELS_CODE>/flow_models/fit.py  -i 2000 -U 10 -L 8 -y {packets,flows,octets} ../length.csv
python3 <FLOW_MODELS_CODE>/flow_models/generate.py -x length -s <SIZE> --seed 0 mixture > <OUTPUT_FLOW_LEN_FILE>.txt
```

>Watch out for the first line of **length.csv**, if *bin_lo* is zero, remove that first line.

### Plotting and Analysis

Matplotlib was used for plotting. The pip dependencies are in the `requirements.txt` file. Create your environment, install the packages, and follow the instructions for each plot.
