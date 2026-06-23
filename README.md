# Dynamic Per-Flow Sampling for Signature-based NIDS

This work contains the source code for the proposal and the experiments for the paper: 

## Repository Structure

- **analyzing_alerts**: Contains the analysis of multiple datasets with Suricata to evaluate flow length and alert positions. More info on the folder's README.
- **baseline_strategies**: Default sampling approaches: flow-packet sampling and queue-packet sampling.
- **evaluation**: Folder containing the configuration files, rules, and scripts to evaluate the different NIDS deployment/sampling strategies.
- **proposal**: Code for the new dynamic per-flow sampling proposal.

## Proposed Solution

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

The following sections described the setup of the experiments performed in the paper.

### Dependencies and Quick Start

The experiments involved two machines: one with Suricata receiving network traffic and another that sends it. Both machines had **Ubuntu 24.04**.

For the Suricata machine, the following dependencies are required:
- [Suricata](https://suricata.io/download/) v8.0.x (other versions can probably be used without any differences)
- eBPF and XDP with a NIC that supports XDP_DRV mode.

For the traffic generation machine:
- [TRex](https://trex-tgn.cisco.com/) v3.08
- [tcpreplay](https://tcpreplay.appneta.com/) 4.4.4 

Go to each machine and download the respective tools. For TRex, there is a [section below with a few notes](#trex) to explain how we configured it.

#### TX Machine Setup

These configurations steps are for using the `main.sh` file and reproducing the exact steps of our paper.

Create the `~/trex_code/` folder in the TX machine, do the following addtional steps:
- Create a `pcap/` folder, and put the PCAPs from
[this drive folder](https://drive.google.com/drive/folders/16GSNiGF1-GUbwDU9qvuuyoewisaGlaQX?usp=sharing) in it. 
- Put `evaluation/scripts/trex/flows_from_file.py` in `~/trex_code/`
- Put `evaluation/scripts/utils/tcpreplay_multi_pcaps.sh` in `~/trex_code/`
- Put each of the 4000000_*.txt file in the subfolders of `evaluation/etc/modelled_flows/` to the newly created `~/trex_code/flows/`.

Finally, you need to use **Python 3.11** with TRex. The latest TRex version is not compatible with the latest Python versions and only works with Python 3.11. Accordingly, on the TX machine, configure it to use `Python 3.11` and install `cffi` with pip. For the venv, create it at `~/trex_venv/`.

#### TRex

- Only one interface (the TX) is used on the config file while the other was a dummy (`/etc/trex_cfg.yaml`)
- The `main.sh `starts both the server and calls the Python program (`evaluation/scripts/trex/flows_from_files.py`) that generates the desired traffic profile. It uses a full path to the TRex installation folders; if your folder was different, adjust it.

##### Observed Errors

When running TRex, watch out for the *mac_sec* module, as the lack of it might cause some errors with little explanation. Verify and install it if needed:
```bash
modinfo macsec
sudo apt-get install linux-modules-extra-$(uname -r) # Install it
```

#### Running

The `main.sh` connects both machines and starts the experiments. If your setup is similar to the one used for the experiments, read the `main.sh` file carefully. You need to change the values of certain parameters (username, ip, interfaces, etc), while for others you need to follow the described name (or change them in both the script and the infrastructure).

### Flow Models

The repo contains the flow model distributions in the folder `evaluation/etc/modelled_flows`. 

If you want to create your own models or a new amount of unique flows, do the following:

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

>**Watch out** for the first line of **length.csv**, if *bin_lo* is zero, remove that first line for the code to properly work.

### Plotting and Analysis

Matplotlib was used for plotting. The pip dependencies are in the `requirements.txt` file. Create your environment, install the packages, and follow the instructions for each plot.

- `motivation_plots.py` was used for the motivation in the initial sections of the paper. 
- `generate_cdf_of_flows.py` was used to generate the CDF plots of the flow models.
- `pkts_and_alerts.py` was used to generate the main graphs and the CPU empircal test. 

