import argparse
import os
import re
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
import numpy as np
import scipy.stats as stats
import matplotlib.lines as mlines

from parsing_files import parse_folders

colors = ["#318526", "#FA5C06", "#4169E1", "#c8ac0d", "#9467bd"]


def get_strategies_and_names(parsed_results, cores, amt=10):
    strategies = sorted(
        parsed_results[cores].keys(),
        key=lambda s: (
            0 if s == "no_sampling" else
            1 if "queue_packet_sample_2" in s else
            2 if "queue_packet_sample_20" in s else
            3 if "flow_packet_sample_1000_" in s else
            4 if "flow_packet_sample_50_60" in s else
            5 if "flow_packet_sample_25_60" in s else
            6 if "flow_packet_sample_10_" in s else
            8 if "proposal_75.0_1000" in s else 9
        )
    )

    strategies_names = []
    for strategy in strategies:
        if strategy == "no_sampling":
            strategies_names.append("No Sampling")
        elif "flow_packet_sample" in strategy:
            split_text = strategy.split("_")
            n = split_text[-2]
            t = split_text[-1]
            strategies_names.append(f"P-FS N={n},R={t}s")
        elif "queue_packet_sample" in strategy:
            split_text = strategy.split("_")
            n = split_text[-1]
            strategies_names.append(f"QS N=1/{n}")
        elif "proposal" in strategy:
            split_text = strategy.split("_", 1)
            # strategies_names.append(f"{split_text[0].title()}\n{split_text[1].replace('_', ' ').title()}")
            strategies_names.append("Proposal")
        
    return strategies[:amt], strategies_names[:amt]

def __mean_std(values):
    if not values:
        return 0.0, 0.0

    return float(np.mean(values)), float(np.std(values))

def compute_metrics(parsed_results, cores, strategies):
    baseline_signatures = parsed_results["baseline"]["unique_signatures"]
    baseline_alerts = parsed_results["baseline"]["unique_alerts"]

    packets_processed, packets_processed_std = [], []
    packets_dropped, packets_dropped_std = [], []
    packets_not_rx_by_os, packets_not_rx_by_os_std = [], []
    packets_filtered_by_xdp, packets_filtered_by_xdp_std = [], []
    found_signatures, found_signatures_std = [], []
    found_alerts, found_alerts_std = [], []

    for strategy in strategies:
        _packets_processed = []
        _packets_dropped = []
        _packets_not_rx_by_os = []
        _packets_filtered_by_xdp = []
        _found_signatures = []
        _found_alerts = []

        for run_data in parsed_results[cores][strategy]:
            tx_packets = int(run_data["tx_packets"])
            if tx_packets <= 0:
                continue

            percentage_packets_processed = (int(run_data["packets_rx_by_suricata"]) - int(run_data["drops"])) / tx_packets * 100
            _packets_processed.append(percentage_packets_processed)

            percentage_packets_dropped = int(run_data["drops"]) / tx_packets * 100
            _packets_dropped.append(percentage_packets_dropped)

            percentage_packets_not_rx_by_os = (tx_packets - int(run_data["rx_packets"])) / tx_packets * 100
            _packets_not_rx_by_os.append(percentage_packets_not_rx_by_os)

            if "no_sampling" in strategy:
                _packets_filtered_by_xdp.append(0.0)
            else:
                percentage_packets_filtered_by_xdp = (int(run_data["rx_packets"]) - int(run_data["packets_rx_by_suricata"])) / tx_packets * 100
                _packets_filtered_by_xdp.append(percentage_packets_filtered_by_xdp)

            found_signatures_percentage = float(len(run_data["unique_signatures"] & baseline_signatures) / len(baseline_signatures) * 100) if baseline_signatures else 0
            _found_signatures.append(found_signatures_percentage)
            found_alerts_percentage = float(len(run_data["unique_alerts"] & baseline_alerts) / len(baseline_alerts) * 100) if baseline_alerts else 0
            _found_alerts.append(found_alerts_percentage)

        mean_value, std_value = __mean_std(_packets_processed)
        packets_processed.append(mean_value)
        packets_processed_std.append(std_value)

        mean_value, std_value = __mean_std(_packets_dropped)
        packets_dropped.append(mean_value)
        packets_dropped_std.append(std_value)

        mean_value, std_value = __mean_std(_packets_not_rx_by_os)
        packets_not_rx_by_os.append(mean_value)
        packets_not_rx_by_os_std.append(std_value)

        mean_value, std_value = __mean_std(_packets_filtered_by_xdp)
        packets_filtered_by_xdp.append(mean_value)
        packets_filtered_by_xdp_std.append(std_value)

        mean_value, std_value = __mean_std(_found_signatures)
        found_signatures.append(mean_value)
        found_signatures_std.append(std_value)

        mean_value, std_value = __mean_std(_found_alerts)
        found_alerts.append(mean_value)
        found_alerts_std.append(std_value)

    return {
        "packets_processed": packets_processed,
        "packets_processed_std": packets_processed_std,
        "packets_dropped": packets_dropped,
        "packets_dropped_std": packets_dropped_std,
        "packets_not_rx_by_os": packets_not_rx_by_os,
        "packets_not_rx_by_os_std": packets_not_rx_by_os_std,
        "packets_filtered_by_xdp": packets_filtered_by_xdp,
        "packets_filtered_by_xdp_std": packets_filtered_by_xdp_std,
        "found_signatures": found_signatures,
        "found_signatures_std": found_signatures_std,
        "found_alerts": found_alerts,
        "found_alerts_std": found_alerts_std,
        "max_baseline_signatures": len(baseline_signatures),
    }

def __mark_best_strategy(ax, x, metric, mode="alerts"):
    metric_array = np.asarray(metric, dtype=float)
    best_y = float(np.max(metric_array))
    best_indices = np.where(np.isclose(metric_array, best_y))[0]

    for idx, best_idx in enumerate(best_indices):
        best_x = x[best_idx]
        ax.scatter(best_x, best_y, s=140, facecolors='none', edgecolors='black', linestyle='--' if mode == "alerts" else '-', linewidths=1.5, zorder=6)
        

def __combined_metric_legend_handles():
    return [
        Patch(facecolor="#c8ac0d", alpha=0.8, label="Packets Not RX by OS"),
        Patch(facecolor="#4169E1", alpha=0.8, label="Packets Filtered by XDP"),
        Patch(facecolor="#FA5C06", alpha=0.8, label="Packets Dropped by Suricata"),
        Patch(facecolor="#318526", alpha=0.8, label="Packets Processed"),
        Line2D([0], [0], color="darkgreen", linewidth=2, linestyle="-", label="Correct Signatures (%)"),
        Line2D([0], [0], color="darkgreen", linewidth=2, linestyle="--", label="Correct Alerts (%)"),
    ]


def __add_model_legend(ax, model_label):
    ax.text(
        -0.09,
        0.5,
        model_label.upper(),
        transform=ax.transAxes,
        rotation=90,
        ha="center",
        va="center",
        fontsize=11,
        fontweight="bold",
    )

def __plot_packets_and_alerts(ax, ax2, x, metrics, strategies_names, model_label=None, show_legends=True, show_xticks=True):
    # Keep detection curves above bar stacks from the twin axis.
    ax.set_zorder(3)
    ax2.set_zorder(2)
    ax.patch.set_alpha(0.0)

    # Left axis: correctly identified metrics.
    ax.set_ylabel('Correctly Identified (%)', color="darkgreen")
    ax.tick_params(axis='y', labelcolor="darkgreen")
    ax.set_ylim(0, 105)

    ax.errorbar(x, metrics["found_signatures"], yerr=metrics["found_signatures_std"], color="darkgreen", marker='s', linewidth=2, markersize=3, label='Correct Signatures (%)')
    ax.errorbar(x, metrics["found_alerts"], yerr=metrics["found_alerts_std"], color="darkgreen", marker='s', linestyle='--', linewidth=2, markersize=3, label='Correct Alerts (%)')

    if metrics["found_signatures"]:
        __mark_best_strategy(ax, x, metrics["found_signatures"], mode="signatures")
    if metrics["found_alerts"]:
        __mark_best_strategy(ax, x, metrics["found_alerts"])

    
    # Right axis: packet breakdown.
    ax2.bar(x, metrics["packets_processed"], yerr=metrics["packets_processed_std"], capsize=3, color=colors[0], alpha=0.8, label='Packets Processed')
    ax2.bar(x, metrics["packets_dropped"], bottom=metrics["packets_processed"], yerr=metrics["packets_dropped_std"], capsize=3, color=colors[1], alpha=0.8, label='Packets Dropped by Suricata')
    ax2.bar(x, metrics["packets_filtered_by_xdp"], bottom=[i+j for i,j in zip(metrics["packets_processed"], metrics["packets_dropped"])], yerr=metrics["packets_filtered_by_xdp_std"], capsize=3, color=colors[2], alpha=0.8, label='Packets Filtered by XDP')
    ax2.bar(x, metrics["packets_not_rx_by_os"], bottom=[i+j+k for i,j,k in zip(metrics["packets_processed"], metrics["packets_dropped"], metrics["packets_filtered_by_xdp"])], yerr=metrics["packets_not_rx_by_os_std"], capsize=3, color=colors[3], alpha=0.8, label='Packets Not RX by OS')
    ax2.set_ylabel('Packets (%)', color='black')
    ax2.tick_params(axis='y', labelcolor='black')
    ax2.set_ylim(0, 105)

    ax.set_xticks(x)
    if show_xticks:
        ax.set_xticklabels(strategies_names, rotation=20, ha='center')
    else:
        ax.set_xticklabels([])

    ax.set_axisbelow(True)
    ax.grid(True, axis='y', alpha=0.4)

    if model_label:
        __add_model_legend(ax, model_label)

    if show_legends:
        ax.legend(handles=__combined_metric_legend_handles(), bbox_to_anchor=(0, 1.02, 1, 0.2), loc="lower center", ncol=3, fontsize=10)
    
def plot_packets_and_alerts(per_model_results, output_folder):
    requested_shared_models = ["agh", "bras", "cicids2017_monday"]
    lowered_model_keys = {model.lower(): model for model in per_model_results.keys()}
    shared_models = [lowered_model_keys[model] for model in requested_shared_models if model in lowered_model_keys]

    if "no_background" not in per_model_results:
        print("Model no_background not found. Skipping packets/alerts plots.")
        return
    if len(shared_models) < 3:
        print("One or more shared models (AGH, BRAS, CICIDS2017_Monday) are missing. Skipping stacked shared plot.")
        print(shared_models)

    no_background_cores = set(per_model_results["no_background"].keys()) - {"baseline"}
    shared_cores = set(no_background_cores)
    for model in shared_models:
        shared_cores &= (set(per_model_results[model].keys()) - {"baseline"})

    for cores in sorted(shared_cores):
        final_output_folder = os.path.join(output_folder, "no_background/" + cores + "_cores")
        os.makedirs(final_output_folder, exist_ok=True)

        # Plot 1: no_background only
        no_bg_results = per_model_results["no_background"]
        strategies, strategies_names = get_strategies_and_names(no_bg_results, cores, amt=9)
        x = np.arange(len(strategies))
        metrics = compute_metrics(no_bg_results, cores, strategies)

        fig_single, ax_single = plt.subplots(figsize=(12, 5))
        ax2_single = ax_single.twinx()
        __plot_packets_and_alerts(ax_single, ax2_single, x, metrics, strategies_names, model_label=None, show_legends=True, show_xticks=True)
        output_path_single = os.path.join(final_output_folder, f"no_background_{cores}_cores.png")
        plt.tight_layout()
        plt.savefig(output_path_single, dpi=400)
        plt.close(fig_single)

        final_output_folder = output_folder
        # Plot 2: AGH, BRAS, CICIDS2017_Monday stacked
        if len(shared_models) == 3:
            fig_shared, axes = plt.subplots(3, 1, figsize=(13, 11), sharex=True)

            ref_strategies, ref_strategy_names = get_strategies_and_names(per_model_results[shared_models[0]], cores)
            common_strategies = [
                strategy for strategy in ref_strategies
                if all(strategy in per_model_results[model][cores] for model in shared_models)
            ]
            common_strategy_names = [
                ref_strategy_names[ref_strategies.index(strategy)] for strategy in common_strategies
            ]
            x_shared = np.arange(len(common_strategies))

            for idx, model in enumerate(shared_models):
                ax = axes[idx]
                ax2 = ax.twinx()

                metrics_shared = compute_metrics(per_model_results[model], cores, common_strategies)
                show_x = (idx == len(shared_models) - 1)
                __plot_packets_and_alerts(ax, ax2, x_shared, metrics_shared, common_strategy_names, model_label=model, show_legends=False, show_xticks=show_x)

            fig_shared.legend(handles=__combined_metric_legend_handles(), loc="upper center", bbox_to_anchor=(0.5, 0.98), ncol=3, fontsize=10)
            fig_shared.subplots_adjust(top=0.92, hspace=0.50)
            output_path_shared = os.path.join(final_output_folder, f"models_compared_{cores}_cores.png")
            fig_shared.tight_layout(rect=[0.015, 0, 1, 0.93])
            plt.savefig(output_path_shared, dpi=400)
            plt.close(fig_shared)


# Measure the number of correct and missed alerts compared to the baseline
def __original_alerts_to_baseline(baseline_alerts, strategy_alerts):
    correct_alerts = 0
    missed_alerts = 0

    for flow, signatures in baseline_alerts.items():
        if flow in strategy_alerts:
            strategy_signatures = strategy_alerts[flow]
            for signature in signatures.keys():
                if signature in strategy_signatures:
                    difference = signatures[signature] - strategy_signatures[signature]
                    if difference > 0:
                        correct_alerts += strategy_signatures[signature]
                        missed_alerts += difference
                    else:
                        correct_alerts += signatures[signature]
                else:
                    missed_alerts += signatures[signature]
        else:
            for signature in signatures.keys():
                missed_alerts += signatures[signature]

    return correct_alerts, missed_alerts

def plot_alerts_vs_baseline(parsed_results, output_folder):
    baseline_alerts = parsed_results["baseline"].get("alerts", {})
    baseline_unique_alerts = parsed_results["baseline"].get("unique_alerts", set())
    baseline_unique_signatures = parsed_results["baseline"].get("unique_signatures", set())

    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        strategies, strategies_names = get_strategies_and_names(parsed_results, cores)
        x = np.arange(len(strategies))

        total_alerts_pct, total_alerts_std = [], []
        unique_alerts_pct, unique_alerts_std = [], []
        unique_signatures_mode_pct = []

        for strategy in strategies:
            total_alerts, unique_alert_values, unique_signature_values = [], [], []

            for run_data in parsed_results[cores][strategy]:
                correct_alerts, missed_alerts = __original_alerts_to_baseline(baseline_alerts, run_data.get("alerts", {}))
                total_alerts_vs_baseline = (correct_alerts / (correct_alerts + missed_alerts)) * 100 if (correct_alerts + missed_alerts) > 0 else 0
                total_alerts.append(total_alerts_vs_baseline)

                correct_unique_alerts = len(run_data.get("unique_alerts", set()) & baseline_unique_alerts)
                unique_alerts_vs_baseline = (correct_unique_alerts / len(baseline_unique_alerts) * 100) if baseline_unique_alerts else 0
                unique_alert_values.append(unique_alerts_vs_baseline)

                correct_unique_signatures = len(run_data.get("unique_signatures", set()) & baseline_unique_signatures)
                unique_signature_values.append(correct_unique_signatures)

            mean_value, std_value = __mean_std(total_alerts)
            total_alerts_pct.append(mean_value)
            total_alerts_std.append(std_value)

            mean_value, std_value = __mean_std(unique_alert_values)
            unique_alerts_pct.append(mean_value)
            unique_alerts_std.append(std_value)

            mode_percentage = (stats.mode(unique_signature_values).mode / len(baseline_unique_signatures) * 100) if baseline_unique_signatures else 0
            unique_signatures_mode_pct.append(mode_percentage)

        _, ax = plt.subplots(figsize=(12, 6))
        ax.errorbar(x, total_alerts_pct, yerr=total_alerts_std, marker="o", linewidth=2.2, color="#e15759", capsize=4, label="Total Alerts (Mean)")
        ax.errorbar(x, unique_alerts_pct, yerr=unique_alerts_std, marker="s", linewidth=2.2, color="#4e79a7", capsize=4, label="Unique Alerts (Mean)")
        ax.plot(x, unique_signatures_mode_pct, marker="^", linewidth=2.2, color="#59a14f", label="Unique Signatures (Mode)")

        ax.set_xlabel("Strategies")
        ax.set_ylabel("Compared to Baseline (%)")
        ax.set_title(f"Alert Metrics vs Baseline - Cores: {cores}")
        ax.set_ylim(-5, 105)
        ax.set_xticks(x)
        ax.set_xticklabels(strategies_names, rotation=50, ha="center")
        ax.grid(True, axis="y", alpha=0.4)
        ax.legend()

        plt.tight_layout()
        final_output_folder = os.path.join(output_folder, cores+"_cores")
        os.makedirs(final_output_folder, exist_ok=True)
        output_path = os.path.join(final_output_folder, f"alerts_comparison_vs_baseline_{cores}_cores.png")
        plt.savefig(output_path)
        plt.close()

def plot_cpu_usage(parsed_results, output_folder, model):
    # Colors for strategy types
    strategy_colors = {
        "no_sampling": "royalblue",
        "flow_packet_sample": "wheat",
        "queue_packet_sample": "#59a14f",
        "proposal": "firebrick"
    }
    # Markers to differentiate configurations within the same strategy type
    markers = ["o", "s", "^", "D", "v", "*", "x", "p", "h"]
    
    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        subset_df = parsed_results[cores]
        # For each strategy, plot the timeline of avg CPU usage per second
        __, ax = plt.subplots(figsize=(12, 6))
        
        # Track marker index per strategy type
        strategy_marker_idx = {}
        stategies, strategies_names = get_strategies_and_names(parsed_results, cores, amt=9 if model == "no_background" else 10)
        for idx, strategy in enumerate(stategies):
            runs = subset_df[strategy]
            # Collect all runs' (multiple loops) cpu_usage lists
            cpu_usages_all_runs = [run['cpu_usage'] for run in runs if run['cpu_usage']]
            if not cpu_usages_all_runs:
                continue
            min_len = min(len(run) for run in cpu_usages_all_runs)
            avg_cpu_usage_per_second = [
                np.mean([run[i] for run in cpu_usages_all_runs]) for i in range(min_len)
            ]
            
            # Determine strategy type and get color
            if "no_sampling" in strategy:
                strategy_type = "no_sampling"
            elif "flow_packet_sample" in strategy:
                strategy_type = "flow_packet_sample"
            elif "queue_packet_sample" in strategy:
                strategy_type = "queue_packet_sample"
            elif "proposal" in strategy:
                strategy_type = "proposal"
            else:
                strategy_type = strategy
            
            color = strategy_colors.get(strategy_type, "gray")
            # Get marker for this configuration
            if strategy_type not in strategy_marker_idx:
                strategy_marker_idx[strategy_type] = 0
                
            marker_idx = strategy_marker_idx[strategy_type]
            marker = markers[marker_idx % len(markers)]
            strategy_marker_idx[strategy_type] += 1
            
            ax.plot(avg_cpu_usage_per_second, label=strategies_names[idx], 
                    color=color, marker=marker, markevery=max(1, len(avg_cpu_usage_per_second)//10))

        ax.set_ylim(-5, 105)
        ax.set_xlabel('Time (s)')
        ax.set_ylabel('Avg. CPU Usage (%)')
        ax.set_title(f'CPU Usage Timeline - Cores: {cores}')
        ax.legend(fontsize=12)
        plt.tight_layout()
        final_output_folder = os.path.join(output_folder, cores+"_cores")
        os.makedirs(final_output_folder, exist_ok=True)
        output_path = os.path.join(final_output_folder, f'cpu_usage_timeline_{cores}_cores.png')
        plt.savefig(output_path)
        plt.close()

# Create matrices for signatures, alerts, and drops based on the configrations evalauted (N, T)
def __obtain_heatmap_matrix(parsed_results, cores, configurations, baseline_signatures, baseline_alerts):
    n_values = sorted({item[1] for item in configurations})
    t_values = sorted({item[2] for item in configurations})

    n_index = {value: idx for idx, value in enumerate(n_values)}
    t_index = {value: idx for idx, value in enumerate(t_values)}
    
    sig_matrix = np.full((len(n_values), len(t_values)), np.nan)
    alert_matrix = np.full((len(n_values), len(t_values)), np.nan)
    drops_matrix = np.full((len(n_values), len(t_values)), np.nan)

    for strategy, n_value, t_value in configurations:
        sig_values, alert_values, drops_values = [], [], []

        for run_data in parsed_results[cores][strategy]:
            alert_pct = len(run_data["unique_alerts"] & baseline_alerts) / len(baseline_alerts) * 100 if baseline_alerts else 0
            alert_values.append(alert_pct)

            sig_pct = len(run_data["unique_signatures"] & baseline_signatures) / len(baseline_signatures) * 100 if baseline_signatures else 0
            sig_values.append(sig_pct)

            drops_values.append(int(run_data["drops"]))

        row = n_index[n_value]
        col = t_index[t_value]
        sig_matrix[row, col] = np.mean(sig_values) if sig_values else np.nan
        alert_matrix[row, col] = np.mean(alert_values) if alert_values else np.nan
        drops_matrix[row, col] = np.mean(drops_values) if drops_values else np.nan

    return sig_matrix, alert_matrix, drops_matrix

def plot_heatmap_sampling(parsed_results, output_folder, sampling_type):
    baseline_signatures = set(parsed_results["baseline"]["unique_signatures"])
    baseline_alerts = set(parsed_results["baseline"]["unique_alerts"])
    flow_strategy_pattern = re.compile(r"flow_packet_sample_(\d+(?:\.\d+)?)_(\d+(?:\.\d+)?)$")
    proposal_strategy_pattern = re.compile(r"proposal_(\d+(?:\.\d+)?)_(\d+(?:\.\d+)?)$")

    if sampling_type not in {"flow_sampling", "proposal"}:
        raise ValueError("sampling_type must be 'flow_sampling' or 'proposal'")

    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        configurations = []
        for strategy in parsed_results[cores].keys():
            if sampling_type == "flow_sampling":
                match = flow_strategy_pattern.search(strategy)
            elif sampling_type == "proposal":
                match = proposal_strategy_pattern.search(strategy)
            
            if not match:
                continue
            
            configurations.append((strategy, float(match.group(1)), float(match.group(2))))

        if not configurations:
            continue

        n_values = sorted({item[1] for item in configurations})
        t_values = sorted({item[2] for item in configurations})

        sig_matrix, alert_matrix, drops_matrix = __obtain_heatmap_matrix(parsed_results, cores, configurations, baseline_signatures, baseline_alerts)
        for matrix, title, filename_prefix, cmap, vmin, vmax, is_percentage in [
            (sig_matrix, "Correct Signatures", "signatures", "RdYlGn", 0, 100, True),
            (alert_matrix, "Correct Alerts (%)", "alerts", "RdYlGn", 0, 100, True),
            (drops_matrix, "Packets Dropped by Suricata", "drops", "RdYlGn_r", None, None, False),
        ]:
            _, ax = plt.subplots(
                figsize=(max(8, len(t_values) * 2.2), max(4.5, len(n_values) * 1.8))
            )

            im = ax.imshow(matrix, cmap=cmap, vmin=vmin, vmax=vmax, aspect="auto")
            plt.colorbar(im, ax=ax, label=title)

            ax.set_xticks(np.arange(len(t_values)))
            ax.set_xticklabels([f"{t:g}" for t in t_values])
            ax.set_yticks(np.arange(len(n_values)))
            ax.set_yticklabels([f"{n:g}" for n in n_values])
            ax.set_xlabel(f"R ({'s' if 'flow_sampling' in sampling_type else 'ms'})")
            ax.set_ylabel("N")
            ax.set_title(title, fontsize=12)

            ax.set_xticks(np.arange(-0.5, len(t_values), 1), minor=True)
            ax.set_yticks(np.arange(-0.5, len(n_values), 1), minor=True)
            ax.grid(which="minor", color="white", linestyle="-", linewidth=1.5)
            ax.tick_params(which="minor", bottom=False, left=False)

            for i in range(len(n_values)):
                for j in range(len(t_values)):
                    val = matrix[i, j]
                    if not np.isnan(val):
                        label = f"{val:.1f}%" if is_percentage else f"{int(val):,}"
                        ax.text(j, i, label, ha="center", va="center", color="black")

            plot_title = "Flow Sampling" if sampling_type == "flow_sampling" else "Proposal"
            # plt.suptitle(f"{plot_title} Detection Performance - Cores: {cores}", fontsize=14)
            plt.tight_layout()

            final_output_folder = os.path.join(output_folder, cores+"_cores")
            os.makedirs(final_output_folder, exist_ok=True)
            output_path = os.path.join(final_output_folder, f"heatmap_{sampling_type}_{filename_prefix}_{cores}_cores.png")
            plt.savefig(output_path)
            plt.close()

# Line plot comparing different CPU and T configurations
def plot_cpu_test(parsed_results, output_folder):
    baseline_signatures = set(parsed_results["baseline"]["unique_signatures"])
    baseline_alerts = set(parsed_results["baseline"]["unique_alerts"])

    for cores in sorted(parsed_results.keys()):
        if cores == "baseline":
            continue

        per_time_data = {}

        proposal_names = [name for name in parsed_results[cores].keys() if "proposal" in name]
        sorted_proposal = sorted(proposal_names, key=lambda x:float(x.split("_")[1]))

        for strategy in sorted_proposal:
            cpu = strategy.split("_")[1]
            time = strategy.split("_")[2]
            if time not in per_time_data:
                per_time_data[time] = {"cpus": [], "alerts": [], "signatures": [], "drops": []}
            
            avg_correct_alerts = []
            avg_correct_signatures = []
            avg_drops = []
            for run in parsed_results[cores][strategy]:
                correct_alerts = float(len(run["unique_alerts"] & baseline_alerts) / len(baseline_alerts) * 100) if baseline_alerts else 0
                correct_signatures = float(len(run["unique_signatures"] & baseline_signatures)  / len(baseline_signatures) * 100) if baseline_signatures else 0
                drops = int(run["drops"]) / int(run["tx_packets"]) * 100

                avg_correct_alerts.append(correct_alerts)
                avg_correct_signatures.append(correct_signatures)
                avg_drops.append(drops)

            per_time_data[time]["cpus"].append(float(cpu))
            per_time_data[time]["alerts"].append(np.mean(avg_correct_alerts))
            per_time_data[time]["signatures"].append(np.mean(avg_correct_signatures))
            per_time_data[time]["drops"].append(np.mean(avg_drops))

            
        _, ax = plt.subplots(figsize=(8, 6))
        x = per_time_data[time]["cpus"]
        linestyle_colors = {"alerts": {"color": colors[0], "linestyle": "-"}, 
                                "signatures": {"color": colors[1], "linestyle": "--"},
                                    "drops": {"color": colors[2], "linestyle": "-."}}
        markers = ['o', 'v', 's']
        for i, time in enumerate(per_time_data):
            ax.plot(x,  per_time_data[time]["alerts"], color=linestyle_colors["alerts"]["color"], linestyle=linestyle_colors["alerts"]["linestyle"], marker=markers[i % len(markers)])
            ax.plot(x,  per_time_data[time]["signatures"], color=linestyle_colors["signatures"]["color"], linestyle=linestyle_colors["signatures"]["linestyle"], marker=markers[i % len(markers)])
            ax.plot(x,  per_time_data[time]["drops"], color=linestyle_colors["drops"]["color"], linestyle=linestyle_colors["drops"]["linestyle"], marker=markers[i % len(markers)])

        handles = [
            mlines.Line2D([], [], color=linestyle_colors["alerts"]["color"], linestyle=linestyle_colors["alerts"]["linestyle"], label='Correct Alerts'),
            mlines.Line2D([], [], color=linestyle_colors["signatures"]["color"], linestyle=linestyle_colors["signatures"]["linestyle"], label='Correct Signatures'),
            mlines.Line2D([], [], color=linestyle_colors["drops"]["color"], linestyle=linestyle_colors["drops"]["linestyle"], label='Dropped Packets'),
        ]
        handles.extend((mlines.Line2D([], [], color="gray", linestyle="none", marker=markers[i % len(markers)], label=f'$T$ = {t}ms') for i, t in enumerate(per_time_data)))

        ax.set_ylim(-5, 105)
        ax.set_ylabel("Percentage (%)")
        ax.set_xlabel('$CPU_{limit}$')
        ax.legend(handles=handles, ncol=2, bbox_to_anchor=(1, 0.35), loc="center right")
        ax.grid(True, alpha=0.4)
        plt.tight_layout()
        final_output_folder = os.path.join(output_folder, cores+"_cores")
        os.makedirs(final_output_folder, exist_ok=True)
        output_path = os.path.join(final_output_folder, f"proposal_configurations_{cores}_cores.png")
        plt.savefig(output_path, dpi=400)
        plt.close()


def main():
    parser = argparse.ArgumentParser(description='Process input and output folders')
    parser.add_argument('-i', '--input_folder', type=str, help='Path to input folder', required=True)
    parser.add_argument('-o', '--output_folder', type=str, help='Path to output folder', required=True)
    
    args = parser.parse_args()

    if not os.path.exists(args.output_folder):
        os.makedirs(args.output_folder, exist_ok=True)


    per_model_results = {}
    for folder in os.listdir(args.input_folder):
        path = os.path.join(args.input_folder, folder)
        model = folder.split("_", 2)[-1] if folder.startswith("normal") else folder
        if not os.path.exists(path):
            print(f"Model folder {path} does not exist. Skipping.")
            continue
        
        if model.lower() not in {"agh", "bras", "cicids2017_monday", "no_background"}:
            print(f"Model {model} is not one of AGH/BRAS/CICIDS2017/no_background. Skipping.")
            continue

        print(f"Processing folder {model}")

        if model not in per_model_results:
            per_model_results[model] = {}

        parsed_results = parse_folders(path)
        per_model_results[model] = parsed_results

        output_model_folder = os.path.join(args.output_folder, model)
        os.makedirs(output_model_folder, exist_ok=True)
        
        plt.rcParams.update({'font.size': 14})

        # plot_cpu_usage(parsed_results, output_model_folder, model)
        # plot_heatmap_sampling(parsed_results, output_model_folder, "flow_sampling")
        # plot_heatmap_sampling(parsed_results, output_model_folder, "proposal")
        plot_cpu_test(parsed_results, output_model_folder)

    plt.rcParams.update(plt.rcParamsDefault)
    plot_packets_and_alerts(per_model_results, args.output_folder)


    # alerts_appearing_after_others = 0
    # for flow_key, signatures in parsed_results["baseline"]["alerts"].items():
    #     alerts_appearing_after_others += len(signatures) - 1

    # print(f"Flows with alerts: {len(parsed_results['baseline']['alerts'])}")
    # print(f"Total unique alerts in baseline: {len(parsed_results['baseline']['unique_alerts'])}")
    # print(f"Unique alerts appearing after others: {alerts_appearing_after_others}")

        


if __name__ == '__main__':
    main()