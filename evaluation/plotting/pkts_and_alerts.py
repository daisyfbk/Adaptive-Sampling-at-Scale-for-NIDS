import argparse
import os
import re
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
import numpy as np
import matplotlib.lines as mlines

from parsing_files import parse_experiments, parse_baseline

colors = ["#318526", "#FA5C06", "#4169E1", "#c8ac0d", "#9467bd"]
markers = ["o", "v", "s", "D", "^", "*", "x", "p", "h"]

# The strategies that will be compared in the final graphs
def get_strategies_and_names(parsed_results, cores, amt=9):
    strategies = sorted(
        parsed_results[cores].keys(),
        key=lambda s: (
            0 if "no_sampling" in s else
            1 if "packet_sampling_2" in s else
            2 if "packet_sampling_20" in s else
            3 if "spfs_1000_15" in s else
            4 if "spfs_50_60" in s else
            5 if "spfs_25_60" in s else
            6 if "cctrack" in s else
            7 if "asflow_65.0_125" in s 
            else 8
        )
    )

    strategies_names = []
    for strategy in strategies:
        if strategy == "no_sampling":
            strategies_names.append("No Sampling")
        elif "pfring" in strategy:
            strategies_names.append("No Sampling\nPF_RING")
        elif "spfs" in strategy:
            split_text = strategy.split("_")
            n = split_text[-2]
            t = split_text[-1]
            strategies_names.append(f"SPFS $N={n}$,\n$R={t}s$")
        elif "packet_sampling" in strategy:
            split_text = strategy.split("_")
            n = split_text[-1]
            strategies_names.append(f"PS $N={n}$")
        elif "cctrack" in strategy:
            strategies_names.append(f"CCTrack")
        elif "asflow" in strategy:
            split_text = strategy.split("_", 1)
            strategies_names.append("ASFlow")
        
    return strategies[:amt], strategies_names[:amt]

def __mean_sd(values):
    if not values:
        return 0.0, 0.0

    return float(np.mean(values)), float(np.std(values))

def compute_metrics(parsed_results, baseline_results, cores, strategies):
    baseline_signatures = baseline_results["unique_signatures"]
    baseline_alerts = baseline_results["unique_alerts"]

    packets_processed, packets_processed_sd = [], []
    packets_dropped, packets_dropped_sd = [], []
    packets_dropped_by_system, packets_dropped_by_system_sd = [], []
    packets_filtered, packets_filtered_sd = [], []
    found_signatures, found_signatures_sd = [], []
    found_alerts, found_alerts_sd = [], []

    for strategy in strategies:
        _packets_processed = []
        _packets_dropped = []
        _packets_dropped_by_system = []
        _packets_filtered = []
        _found_signatures = []
        _found_alerts = []

        for run_data in parsed_results[cores][strategy]:
            tx_packets = int(run_data["tx_packets"])
            if tx_packets <= 0:
                continue

            # Suricata capture.kernel_packets (rx_packets) includes packets that were dropped by the OS before reaching Suricata
            # This function accounts for packets that were rx by the OS but not seen by Suricata, and yet, were not dropped by it. When using PF_RING this appeared.
            percentage_packets_dropped_by_system = (tx_packets - int(run_data["rx_packets"])) / tx_packets * 100
            _packets_dropped_by_system.append(percentage_packets_dropped_by_system)

            # Packets filtered by XDP or CCTrack
            percentage_packets_filtered = (int(run_data["rx_packets"]) - int(run_data["packets_rx_by_suricata"])) / tx_packets * 100
            _packets_filtered.append(percentage_packets_filtered)

            # Packets dropped
            percentage_packets_dropped = int(run_data["drops"]) / tx_packets * 100
            _packets_dropped.append(percentage_packets_dropped)

            # Packets that suricata processed after filtering and dropping
            percentage_packets_processed = (int(run_data["packets_rx_by_suricata"]) - int(run_data["drops"])) / tx_packets * 100
            _packets_processed.append(percentage_packets_processed)

            found_signatures_percentage = float(len(run_data["unique_signatures"] & baseline_signatures) / len(baseline_signatures) * 100) if baseline_signatures else 0
            _found_signatures.append(found_signatures_percentage)
            found_alerts_percentage = float(len(run_data["unique_alerts"] & baseline_alerts) / len(baseline_alerts) * 100) if baseline_alerts else 0
            _found_alerts.append(found_alerts_percentage)

        print("Strategy:", strategy)
        mean_value, sd_value = __mean_sd(_packets_processed)
        packets_processed.append(mean_value)
        packets_processed_sd.append(sd_value)

        mean_value, sd_value = __mean_sd(_packets_dropped)
        packets_dropped.append(mean_value)
        packets_dropped_sd.append(sd_value)

        mean_value, sd_value = __mean_sd(_packets_dropped_by_system)
        packets_dropped_by_system.append(mean_value)
        packets_dropped_by_system_sd.append(sd_value)

        mean_value, sd_value = __mean_sd(_packets_filtered)
        packets_filtered.append(mean_value)
        packets_filtered_sd.append(sd_value)

        mean_value, sd_value = __mean_sd(_found_signatures)
        found_signatures.append(mean_value)
        found_signatures_sd.append(sd_value)
        print("Found signatures (%) mean: ", mean_value, " SD: ", sd_value)

        mean_value, sd_value = __mean_sd(_found_alerts)
        found_alerts.append(mean_value)
        found_alerts_sd.append(sd_value)

        print("Found alerts (%) mean: ", mean_value, " SD: ", sd_value)
        print("*"*40)

    return {
        "packets_processed": packets_processed,
        "packets_processed_sd": packets_processed_sd,
        "packets_dropped": packets_dropped,
        "packets_dropped_sd": packets_dropped_sd,
        "packets_dropped_by_system": packets_dropped_by_system,
        "packets_dropped_by_system_sd": packets_dropped_by_system_sd,
        "packets_filtered": packets_filtered,
        "packets_filtered_sd": packets_filtered_sd,
        "found_signatures": found_signatures,
        "found_signatures_sd": found_signatures_sd,
        "found_alerts": found_alerts,
        "found_alerts_sd": found_alerts_sd,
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
        Patch(facecolor="#c8ac0d", alpha=0.8, label="Packets Dropped by System"),
        Patch(facecolor="#4169E1", alpha=0.8, label="Packets Filtered Out"),
        Patch(facecolor="#FA5C06", alpha=0.8, label="Packets Dropped by Suricata"),
        Patch(facecolor="#318526", alpha=0.8, label="Packets Processed by Suricata"),
        Line2D([0], [0], color="black", linewidth=2, linestyle="-", label="Correct Signatures (%)"),
        Line2D([0], [0], color="black", linewidth=2, linestyle="--", label="Correct Alerts (%)"),
    ]

def __add_type_legend(ax, type_label):
    ax.text(
        0.5,
        1.04,
        type_label.upper(),
        transform=ax.transAxes,
        ha="center",
        va="center",
        fontsize=12,
        fontweight="bold",
    )

def __plot_packets_and_alerts(ax, ax2, x, metrics, strategies_names, type_label=None, show_legends=True, show_xticks=True, skip_ylabel=False, fontsize=12):
    # Keep detection curves above bar stacks from the twin axis.
    ax.set_zorder(3)
    ax2.set_zorder(2)
    ax.patch.set_alpha(0.0)

    # Left axis: correctly identified metrics.
    if not skip_ylabel:
        ax.set_ylabel('Correctly Identified (%)', color="black", fontsize=fontsize)
    ax.tick_params(axis='y', labelcolor="black",  labelsize=fontsize)
    ax.set_ylim(0, 105)

    ax.errorbar(x, metrics["found_signatures"], yerr=metrics["found_signatures_sd"], color="black", marker='s', linewidth=2, markersize=3, label='Correct Signatures (%)')
    ax.errorbar(x, metrics["found_alerts"], yerr=metrics["found_alerts_sd"], color="black", marker='s', linestyle='--', linewidth=2, markersize=3, label='Correct Alerts (%)')

    if metrics["found_signatures"]:
        __mark_best_strategy(ax, x, metrics["found_signatures"], mode="signatures")
    if metrics["found_alerts"]:
        __mark_best_strategy(ax, x, metrics["found_alerts"])
    
    # Precompute stacked bar bottoms
    
    bottom1 = metrics["packets_processed"]
    bottom2 = [i+j for i, j in zip(metrics["packets_processed"], metrics["packets_dropped"])]
    bottom3 = [i+j+k for i, j, k in zip(metrics["packets_processed"], metrics["packets_dropped"], metrics["packets_filtered"])]
    
    # Right axis: packet breakdown.
    ax2.bar(x, metrics["packets_processed"], yerr=metrics["packets_processed_sd"], capsize=3, color=colors[0], alpha=0.8, label='Packets Processed')
    ax2.bar(x, metrics["packets_dropped"], bottom=bottom1, yerr=metrics["packets_dropped_sd"], capsize=3, color=colors[1], alpha=0.8, label='Packets Dropped by Suricata')
    ax2.bar(x, metrics["packets_filtered"], bottom=bottom2, yerr=metrics["packets_filtered_sd"], capsize=3, color=colors[2], alpha=0.8, label='Packets Filtered by XDP')
    ax2.bar(x, metrics["packets_dropped_by_system"], bottom=bottom3, yerr=metrics["packets_dropped_by_system_sd"], capsize=3, color=colors[3], alpha=0.8, label='Packets Not RX by Suricata')
    if not skip_ylabel:
        ax2.set_ylabel('Packets (%)', color='black', fontsize=fontsize)
    ax2.tick_params(axis='y', labelcolor='black', labelsize=fontsize)
    ax2.set_ylim(0, 105)

    ax.set_xticks(x)
    if show_xticks:
        # Format labels: make 'asflow' bold
        formatted_labels = []
        for name in strategies_names:
            if 'asflow' in name.lower():
                formatted_labels.append(f'$\\mathbf{{{name}}}$')
            else:
                formatted_labels.append(name)
        ax.set_xticklabels(formatted_labels, rotation=15, ha='center', fontsize=fontsize)
    else:
        ax.set_xticklabels([])

    ax.set_axisbelow(True)
    ax.grid(True, axis='y', alpha=0.4)

    if type_label:
        __add_type_legend(ax, type_label)

    if show_legends:
        ax.legend(handles=__combined_metric_legend_handles(), bbox_to_anchor=(0, 1.02, 1, 0.2), loc="lower center", ncol=3, fontsize=10.5)
    

def plot_three_profile_packets_and_alerts(per_type_results, baseline_results, output_folder):
    requested_shared_types = ["agh", "bras", "cicids2017_monday"]
    lowered_type_keys = {type.lower(): type for type in per_type_results.keys()}
    shared_types = [lowered_type_keys[type] for type in requested_shared_types if type in lowered_type_keys]

    if len(shared_types) < 3:
        print("One or more profile (AGH, BRAS, CICIDS2017_Monday) are missing from the results. Skipping stacked shared plot.")
        print(shared_types)

    shared_cores = set(per_type_results[shared_types[0]].keys())
    for type in shared_types:
        shared_cores &= (set(per_type_results[type].keys()))

    for cores in sorted(shared_cores):
        if len(shared_types) == 3:
            fig_shared, axes = plt.subplots(3, 1, figsize=(13, 9), sharex=True)

            ref_strategies, ref_strategy_names = get_strategies_and_names(per_type_results[shared_types[0]], cores)
            common_strategies = [
                strategy for strategy in ref_strategies
                if all(strategy in per_type_results[type][cores] for type in shared_types)
            ]
            common_strategy_names = [
                ref_strategy_names[ref_strategies.index(strategy)] for strategy in common_strategies
            ]
            x_shared = np.arange(len(common_strategies))

            for idx, type in enumerate(shared_types):
                ax = axes[idx]
                ax2 = ax.twinx()
                print("\n-------- type:", type, "Cores:", cores, " ------------------")
                metrics_shared = compute_metrics(per_type_results[type], baseline_results, cores, common_strategies)
                show_x = (idx == len(shared_types) - 1)
                __plot_packets_and_alerts(ax, ax2, x_shared, metrics_shared, common_strategy_names, type_label=type, show_legends=False, show_xticks=show_x, skip_ylabel=True)
                
                # Remove individual y-axis labels since we'll add centered ones for the figure
                ax.set_ylabel('')
                ax2.set_ylabel('')

            # Add centered y-axis labels for the entire figure with larger font size
            fig_shared.text(0.01, 0.5, 'Correctly Identified (%)', va='center', rotation='vertical', fontsize=14)
            fig_shared.text(0.99, 0.5, 'Packets (%)', va='center', rotation='vertical', fontsize=14, ha='right')

            fig_shared.legend(handles=__combined_metric_legend_handles(), loc="upper center", bbox_to_anchor=(0.5, 0.98), ncol=3, fontsize=14)
            # Keep bottom at default, increase top for legend, add more right margin
            output_path_shared = os.path.join(output_folder, f"profiles_compared_{cores}_cores.png")
            fig_shared.tight_layout(rect=[0.02, 0.0, 0.98, 0.90])
            plt.savefig(output_path_shared, dpi=400)
            plt.close(fig_shared)

def plot_single_profile_packets_and_alerts(per_type_results, baseline_results, profile, output_folder, amt=7):
    if profile not in per_type_results:
        print(f"Profile {profile} is missing from the results. Skipping plot.")
        return
    
    experiments_cores = set(per_type_results[profile].keys())
    
    for cores in sorted(experiments_cores):
        final_output_folder = os.path.join(output_folder, f"{profile}/" + cores + "_cores")
        os.makedirs(final_output_folder, exist_ok=True)

        parsed_results = per_type_results[profile]
        strategies, strategies_names = get_strategies_and_names(parsed_results, cores, amt=amt)
        x = np.arange(len(strategies))
        metrics = compute_metrics(parsed_results, baseline_results, cores, strategies)
    
        fig_single, ax_single = plt.subplots(figsize=(10, 4))
        ax2_single = ax_single.twinx()
        __plot_packets_and_alerts(ax_single, ax2_single, x, metrics, strategies_names, type_label=None, show_legends=True, show_xticks=True, fontsize=10)
        
        output_path_single = os.path.join(final_output_folder, f"{profile}_{cores}_cores.png")
        plt.tight_layout()
        plt.savefig(output_path_single, dpi=400)
        plt.close(fig_single)


def plot_cpu_usage(parsed_results, output_folder, type):
    # Colors for strategy types
    strategy_colors = {
        "no_sampling": "royalblue",
        "spfs": "wheat",
        "packet_sampling": "#59a14f",
        "cctrack": "orange",
        "asflow": "firebrick"
    }
    
    for cores in sorted(parsed_results.keys()):
        subset_df = parsed_results[cores]
        _, ax = plt.subplots(figsize=(12, 6))
        
        strategy_marker_idx = {}
        strategies, strategies_names = get_strategies_and_names(parsed_results, cores, amt=8 if type == "no_background" else 10)
        for idx, strategy in enumerate(strategies):
            runs = subset_df[strategy]
            # Collect all runs' (multiple loops) cpu_usage lists
            cpu_usages_all_runs = [run['cpu_usage'] for run in runs if run['cpu_usage']]
            if not cpu_usages_all_runs:
                continue
            
            min_len = min(len(run) for run in cpu_usages_all_runs)
            avg_cpu_usage_per_second = [
                np.mean([run[i] for run in cpu_usages_all_runs]) for i in range(min_len)
            ]
            
            # Extract strategy type (name before first digit)
            strategy_type = (re.match(r'([a-z_]+)', strategy).group(1) if re.match(r'([a-z_]+)', strategy) else strategy).rstrip('_')   
            color = strategy_colors.get(strategy_type, "gray")
            # Get marker for this configuration
            if strategy_type not in strategy_marker_idx:
                strategy_marker_idx[strategy_type] = 0
                
            marker_idx = strategy_marker_idx[strategy_type]
            marker = markers[marker_idx % len(markers)]
            strategy_marker_idx[strategy_type] += 1

            ax.legend()
            ax.plot(avg_cpu_usage_per_second, label=strategies_names[idx], 
                    color=color, marker=marker, markevery=max(1, len(avg_cpu_usage_per_second)//10))

        ax.set_ylim(-5, 105)
        ax.set_xlabel('Time (s)')
        ax.set_ylabel('Avg. CPU Usage (%)')
        ax.set_title(f'CPU Usage Timeline - Cores: {cores}')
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

def plot_heatmap_sampling(parsed_results, baseline_results, output_folder, sampling_type):
    baseline_signatures = set(baseline_results["unique_signatures"])
    baseline_alerts = set(baseline_results["unique_alerts"])
    flow_strategy_pattern = re.compile(r"spfs_(\d+(?:\.\d+)?)_(\d+(?:\.\d+)?)$")
    asflow_strategy_pattern = re.compile(r"asflow_(\d+(?:\.\d+)?)_(\d+(?:\.\d+)?)$")

    if sampling_type not in {"spfs", "asflow"}:
        raise ValueError("Sampling_type must be 'spfs' or 'asflow'")

    for cores in sorted(parsed_results.keys()):
        if (cores == "baseline") or (cores == "8"):
            continue

        configurations = []
        for strategy in parsed_results[cores].keys():
            if sampling_type == "spfs":
                match = flow_strategy_pattern.search(strategy)
            elif sampling_type == "asflow":
                match = asflow_strategy_pattern.search(strategy)
            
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
            ax.set_xlabel(f"R ({'s' if 'spfs' in sampling_type else 'ms'})")
            ax.set_ylabel("N")
            ax.set_title(title)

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

            plt.tight_layout()
            final_output_folder = os.path.join(output_folder, cores+"_cores")
            os.makedirs(final_output_folder, exist_ok=True)
            output_path = os.path.join(final_output_folder, f"heatmap_{sampling_type}_{filename_prefix}_{cores}_cores.png")
            plt.savefig(output_path)
            plt.close()

# Line plot comparing different CPU and T configurations
def plot_asflow_cpu_test(parsed_results, baseline_results, output_folder):
    plt.rcParams.update({'font.size': 16})
    baseline_signatures = set(baseline_results["unique_signatures"])
    baseline_alerts = set(baseline_results["unique_alerts"])

    for cores in sorted(parsed_results.keys()):
        per_time_data = {}

        asflow_names = [name for name in parsed_results[cores].keys() if "asflow" in name]
        for strategy in sorted(asflow_names, key=lambda x: float(x.split("_")[1])):
            cpu = strategy.split("_")[1]
            time = strategy.split("_")[2]
            if time not in per_time_data:
                per_time_data[time] = {"cpus": [], "alerts": [], "signatures": [], "drops": []}

            correct_alerts = []
            correct_signatures = []
            drops = []
            for run in parsed_results[cores][strategy]:
                _alerts = float(len(run["unique_alerts"] & baseline_alerts) / len(baseline_alerts) * 100) if baseline_alerts else 0
                _signatures = float(len(run["unique_signatures"] & baseline_signatures)  / len(baseline_signatures) * 100) if baseline_signatures else 0
                _drops = int(run["drops"]) / int(run["tx_packets"]) * 100

                correct_alerts.append(_alerts)
                correct_signatures.append(_signatures)
                drops.append(_drops)

            per_time_data[time]["cpus"].append(float(cpu))
            per_time_data[time]["alerts"].append(np.mean(correct_alerts))
            per_time_data[time]["signatures"].append(np.mean(correct_signatures))
            per_time_data[time]["drops"].append(np.mean(drops))
            
        ordered_time_data = dict(sorted(per_time_data.items(), key=lambda item: float(item[0])))

        _, ax = plt.subplots(figsize=(8, 6))
        x = ordered_time_data[next(iter(ordered_time_data))]["cpus"]
        linestyle_colors = {"alerts": {"color": colors[0], "linestyle": "-"}, 
                                "signatures": {"color": colors[1], "linestyle": "--"},
                                    "drops": {"color": colors[2], "linestyle": "-."}}
        for i, time in enumerate(ordered_time_data):
            ax.plot(x,  ordered_time_data[time]["alerts"], color=linestyle_colors["alerts"]["color"], linestyle=linestyle_colors["alerts"]["linestyle"], marker=markers[i % len(markers)])
            ax.plot(x,  ordered_time_data[time]["signatures"], color=linestyle_colors["signatures"]["color"], linestyle=linestyle_colors["signatures"]["linestyle"], marker=markers[i % len(markers)])
            ax.plot(x,  ordered_time_data[time]["drops"], color=linestyle_colors["drops"]["color"], linestyle=linestyle_colors["drops"]["linestyle"], marker=markers[i % len(markers)])

        handles = [
            mlines.Line2D([], [], color=linestyle_colors["alerts"]["color"], linestyle=linestyle_colors["alerts"]["linestyle"], label='Correct Alerts'),
            mlines.Line2D([], [], color=linestyle_colors["signatures"]["color"], linestyle=linestyle_colors["signatures"]["linestyle"], label='Correct Signatures'),
            mlines.Line2D([], [], color=linestyle_colors["drops"]["color"], linestyle=linestyle_colors["drops"]["linestyle"], label='Dropped Packets'),
        ]
        handles.extend((mlines.Line2D([], [], color="gray", linestyle="none", marker=markers[i % len(ordered_time_data)], label=f'$T$ = {t}ms') for i, t in enumerate(ordered_time_data)))

        ax.set_ylim(-5, 105)
        ax.set_ylabel("Percentage (%)")
        ax.set_xlabel('$CPU_{I}$')
        ax.legend(handles=handles, ncol=2, bbox_to_anchor=(1, 0.35), loc="center right", fontsize=14)
        ax.grid(True, alpha=0.4)
        plt.tight_layout()
        final_output_folder = os.path.join(output_folder, cores+"_cores")
        os.makedirs(final_output_folder, exist_ok=True)
        output_path = os.path.join(final_output_folder, f"asflow_configurations_{cores}_cores.png")
        plt.savefig(output_path, dpi=400)
        plt.savefig(output_path.replace(".png", ".eps"), dpi=400)
        plt.close()


def main():
    parser = argparse.ArgumentParser(description='Process input and output folders')
    parser.add_argument('-i', '--input_folder', type=str, help='Path to input folder', required=True)
    parser.add_argument('-b', '--baseline_folder', type=str, help='Path to baseline folder', required=True)
    parser.add_argument('-o', '--output_folder', type=str, help='Path to output folder', required=True)
    parser.add_argument('--plot_cpu', action='store_true', help='Whether to plot CPU usage timelines')
    
    args = parser.parse_args()

    if not os.path.exists(args.output_folder):
        os.makedirs(args.output_folder, exist_ok=True)

    if not os.path.exists(args.baseline_folder):
        print("Baseline folder does not exist. Exiting.")
        return

    baseline_results = parse_baseline(args.baseline_folder)
    if not baseline_results:
        print("Baseline results could not be parsed. Exiting.")
        return

    per_type_results = {}
    for folder in os.listdir(args.input_folder):
        path = os.path.join(args.input_folder, folder)
        type = folder.split("_", 2)[-1] if folder.startswith("normal") else folder
        if not os.path.exists(path):
            print(f"type folder {path} does not exist. Skipping.")
            continue
        
        if type.lower() not in {"agh", "bras", "cicids2017_monday", "no_background", "fluctuating"}:
            print(f"type {type} is not one of AGH/BRAS/CICIDS2017/no_background/fluctuating. Skipping.")
            continue

        print(f"Processing folder {type}")
        if type not in per_type_results:
            per_type_results[type] = {}

        parsed_results = parse_experiments(path)
        per_type_results[type] = parsed_results

        output_type_folder = os.path.join(args.output_folder, type)
        os.makedirs(output_type_folder, exist_ok=True)
        
        plt.rcParams.update({'font.size': 14})

        if args.plot_cpu:
            plot_asflow_cpu_test(parsed_results, baseline_results, output_type_folder)
        else:
            plot_cpu_usage(parsed_results, output_type_folder, type)
            plot_heatmap_sampling(parsed_results, baseline_results, output_type_folder, "spfs")

    if not args.plot_cpu:
        plot_single_profile_packets_and_alerts(per_type_results, baseline_results, "fluctuating", args.output_folder, amt=9)
        plot_single_profile_packets_and_alerts(per_type_results, baseline_results, "no_background", args.output_folder, amt=7)
        plot_three_profile_packets_and_alerts(per_type_results, baseline_results, args.output_folder)

if __name__ == '__main__':
    main()