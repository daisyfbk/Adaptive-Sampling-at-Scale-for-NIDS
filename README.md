# Adaptive Sampling at Scale for Signature-based NIDS

This repository contains the source code for the proposal and the experiments for the paper: [Do Not (Over)feed the Suricatae: Adaptive
Sampling at Scale for Signature-based NIDS]()

## Repository Structure

- **analyzing_alerts**: Contains the analysis of multiple datasets with Suricata to evaluate flow length and alert positions. More info on the folder's README.
- **asflow**: Code for ASFlow, the proposed adaptive per-flow sampling proposal.
- **evaluation**: Folder containing the configuration files, rules, and scripts to evaluate the different NIDS deployment/sampling strategies.
- **rulesets**: The rulesets usde for the experiments in both `analyzing_alerts` and `evaluation`.
- **static_sampling**: Default sampling approaches: queue-based packet sampling (PS) and sequential per-flow sampling (SPFS).


## ASFlow

ASFlow monitors CPU usage and packet drops from an existing Suricata deployment and adjusts the sampling rate for it.
Pass to it the interface Suricata is attached to, the folder where Suricata logs its outputs, and the CPU cores/threads pinned for Suricata.

To run it:
```bash
cd asflow

cargo build -r

sudo ./target/release/asflow -i <SURICATA_INTERFACE> -s <SURICATA_OUTPUT_FOLDER> -c <SURICATA_CORES_RANGE>
```

### Dependencies

- Rust
- eBPF and XDP with an interface that supports XDP_DRV mode.


## Analzying Alerts 

This folder contains the experiments and results of the analysis of different PCAPs with the [Emerging Threats ruleset](https://rules.emergingthreats.net/open/suricata-7.0.3/).

## Experiments

The following sections described the setup of the experiments performed in the paper. The results and generated graphs are in [this drive folder](https://drive.google.com/drive/folders/16GSNiGF1-GUbwDU9qvuuyoewisaGlaQX?usp=sharing)

### Dependencies and Quick Start

The experiments involved two machines: one with Suricata receiving network traffic and another that sends it. Both machines had **Ubuntu 24.04**.

For the Suricata machine, the following dependencies are required:
- [Suricata](https://suricata.io/download/) v9.0.0-dev (other versions can probably be used without any differences). Download the source code through git to replicate the results for `cctrack`.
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

This script also runs the `cctrack` strategy by default. This requires [our updated `cctrack` version](https://github.com/HenriqueBBrum/cctrack) and should be put in the same level as this repo. Section [Configuring CCTRACK and Suricata](#configuring-cctrack-and-suricata) provides further information on the necessary steps to sucessfully run it.

### Flow Models

This repo contains the used flow model distributions in the folder `evaluation/etc/modelled_flows`. These are automatically used with our evaluation scripts by TRex.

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

Matplotlib was used for plotting and the files are located at `evaluation/plotting/` folder. The pip dependencies are in the `requirements.txt` file. Create your environment, install the packages, and follow the instructions for each plot.

- `motivation_plots.py` was used for the motivation in the initial sections of the paper. 
- `generate_cdf_of_flows.py` was used to generate the CDF plot of the flow models and is used with the results of the `evaluation/etc/modelled_flows/` folder.
- `pkts_and_alerts.py` was used to generate the main graphs and the CPU empirical test, and should be used with the output folder selected for the `main.sh` script. 


### Configuring CCTRACK and Suricata

To start with, follow the installation steps shown in the [updated cctrack repo](https://github.com/HenriqueBBrum/cctrack). Put the cctrack folder at the same level as this repo: 

```
├── cctrack
├── <this repo>
```

Compile the cctrack and install it. Inserting the module is done by the `main.sh` script. The final step is to replace the `source-pfring.c` file in your Suricata folder. Go to it, `cd plugins/pfring/`, `rm source-pfring.c`, and `cp <this repo>/evaluation/etc/cctrack_and_suricata/source-pfring.c plugins/pfring/`.

