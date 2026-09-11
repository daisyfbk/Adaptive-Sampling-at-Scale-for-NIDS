import argparse
import os
import numpy as np
import matplotlib.pyplot as plt

from parsing_files import parse_folders

colors = ["#318526", "#FA5C06", "#4169E1", "#c8ac0d", "#a537c8"]

def plot_flow_sampling_limitations(parsed_results, output_folder):
    strategies = ["flow_packet_sample_1000_60", "flow_packet_sample_1000_15", 
                    "flow_packet_sample_100_60", "flow_packet_sample_100_15", 
                        "flow_packet_sample_10_60", "flow_packet_sample_10_15"]
    strategies_names = ["SPFS N=1000, R=60s", "SPFS N=1000, R=15s", "SPFS N=100, R=60s", "SPFS N=100, R=15s", "SPFS N=10, R=60s", "SPFS N=10, R=15s"]

    model_names = [name for name in sorted(parsed_results.keys(), key=str.lower) if name.lower() in {"agh", "bras"}]
    shared_cores = set(parsed_results[model_names[0]].keys()) - {"baseline"}
    for model_name in model_names[1:]:
        shared_cores &= (set(parsed_results[model_name].keys()) - {"baseline"})

    x = np.arange(len(strategies))
    for cores in shared_cores: 
        fig, ax = plt.subplots(figsize=(10, 6))

        for i, model_name in enumerate(model_names):
            model_results = parsed_results[model_name]
            baseline_signatures = set(model_results["baseline"]["unique_signatures"])
            baseline_alerts = set(model_results["baseline"]["unique_alerts"])

            found_signatures_pct, found_alerts_pct = [], []
            found_signatures_sd, found_alerts_sd = [], []

            for strategy in strategies:
                signature_values, alert_values = [], []
                alerts_total = []
                for run_data in model_results.get(cores, {}).get(strategy, []):
                    alert_pct = len(run_data["unique_alerts"] & baseline_alerts) / len(baseline_alerts) * 100 if baseline_alerts else 0
                    sig_pct = len(run_data["unique_signatures"] & baseline_signatures) / len(baseline_signatures) * 100 if baseline_signatures else 0
                    alert_values.append(alert_pct)
                    signature_values.append(sig_pct)
                    alerts_total.append(len(run_data["unique_alerts"] & baseline_alerts))

                found_signatures_pct.append(np.mean(signature_values) if signature_values else np.nan)
                found_signatures_sd.append(np.std(signature_values) if signature_values else 0.0)
                found_alerts_pct.append(np.mean(alert_values) if alert_values else np.nan)
                found_alerts_sd.append(np.std(alert_values) if alert_values else 0.0)

                if "16" in cores:
                    print("Model", model_name, "Strategy:", strategy, "Alerts mean:", np.mean(alert_values), "sd: ", np.std(alert_values), "Total alerts:", np.mean(alerts_total), len(alerts_total))

            model_label = model_name.upper()
            model_color = colors[i]
            model_marker = "o" if model_name.lower() == "agh" else "v"

            ax.plot(x, found_signatures_pct, marker=model_marker, linestyle="-", linewidth=2.2, color=model_color, label=f"{model_label} Signatures")
            ax.fill_between(x, np.array(found_signatures_pct) - np.array(found_signatures_sd), np.array(found_signatures_pct) + np.array(found_signatures_sd), color=model_color, alpha=0.15)

            ax.plot(x, found_alerts_pct, marker=model_marker, linestyle="--", linewidth=2.2, color=model_color, label=f"{model_label} Alerts")
            ax.fill_between(x, np.array(found_alerts_pct) - np.array(found_alerts_sd), np.array(found_alerts_pct) + np.array(found_alerts_sd), color=model_color, alpha=0.08)

        # ax.set_xlabel("Strategies")
        ax.set_ylabel("Correctly Identified (%)")
        ax.set_ylim(-5, 105)
        ax.set_xticks(x)
        ax.set_xticklabels(strategies_names, rotation=25, ha="center")
        ax.grid(True, alpha=0.4)
        ax.legend(handlelength=3.5, loc="lower right", fontsize=12)

        plt.tight_layout()
        os.makedirs(output_folder, exist_ok=True)
        output_path = os.path.join(output_folder, f"flow_sampling_limitations_agh_bras_{cores}_cores.png")
        plt.savefig(output_path, dpi=400)
        plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description='Process input and output folders')
    parser.add_argument('-i', '--input_folder', type=str, help='Path to input folder with all models', required=True)
    parser.add_argument('-o', '--output_folder', type=str, help='Path to output folder', required=True)

    args = parser.parse_args()

    if not os.path.exists(args.output_folder):
        os.makedirs(args.output_folder, exist_ok=True)

    per_model_results = {}
    for folder in os.listdir(args.input_folder):
        path = os.path.join(args.input_folder, folder)
        model = folder.split("_")[-1]
        if not os.path.exists(path):
            print(f"Model folder {path} does not exist. Skipping.")
            continue

        if model.lower() not in {"agh", "bras"}:
            print(f"Model {model} is not AGH or BRAS. Skipping.")
            continue

        if model not in per_model_results:
            per_model_results[model] = {}

        parsed_results = parse_folders(path)
        per_model_results[model] = parsed_results

    plt.rcParams.update({'font.size': 14})
    plot_flow_sampling_limitations(per_model_results, args.output_folder)


if __name__ == '__main__':
    main()