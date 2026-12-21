#!/usr/bin/env python3
"""
ReTrap — visualization of a run

Draws the 3-axis chart of the authors' xgrapher_base library (CPU, failure
rate, delay, attack rate) when metadata.json is present, otherwise falls back
to a simple 2-axis plot. The library's functions are included below.

Usage:
    # Watch a running attack (auto-refreshes every 2s)
    python3 visualize.py --live data/bind/delegationtrap_20261214_140000

    # Plot completed results (specific run)
    python3 visualize.py data/bind/delegationtrap_20261214_140000

    # Plot all vectors (auto-picks latest run for each)
    python3 visualize.py data/bind/

    # Save to PDF instead of showing
    python3 visualize.py data/bind/ --save result.pdf

CSV format expected (from xeval):
    Batch,QueryTime,TotalCount,ConnectFailCount,TimeoutCount,
    ParseErrorCount,ServfailCount,SuccessCount,AvgDelay
"""

import argparse
import json
import os
import re
import sys
import time

try:
    import pandas as pd
    import matplotlib
    import matplotlib.pyplot as plt
    import numpy as np
except ImportError:
    print("Required packages: pandas matplotlib numpy")
    print("Install with: pip install pandas matplotlib numpy")
    sys.exit(1)

# The 3-axis chart functions of the authors' xgrapher_base library.
HAS_XGRAPHER = True

def log(message):
    print(f"[XGrapher:{time.strftime('%Y-%m-%d %H:%M:%S')}]:{message}")

"""Load metadata and generate summary table"""
def generate_summary_table(metadata_json):
    # log("Generating summary table...")
    metadata = json.load(open(metadata_json, "r"))
    metadata_path = os.path.dirname(metadata_json)

    # Read CPU load data
    resolver_cpu = pd.read_csv(os.path.join(metadata_path, metadata["ResolverCPUFile"]))
    attacker_cpu = pd.read_csv(os.path.join(metadata_path, metadata["MaliciousAthCPUFile"]))

    client_query = pd.read_csv(os.path.join(metadata_path, metadata["QueryFile"]))
    attacker_query = pd.read_csv(os.path.join(metadata_path, metadata["AttackFile"]))

    isProgressive = metadata.get("IsProgressiveAttack", False)
    stepDuration = metadata.get("ProgressiveStepDuration", 0) if isProgressive else 0
    maximumRate = metadata.get("ProgressiveMaximumRate", 0) if isProgressive else 0
    rateList = metadata.get("ProgressiveRateList", []) if isProgressive else []
    # Backward compatibility: build rateList from ProgressiveIncremental if not present
    if isProgressive and not rateList:
        incre = metadata.get("ProgressiveIncremental", 0)
        if incre > 0 and maximumRate > 0:
            rateList = list(range(incre, maximumRate + incre, incre))

    startTime = client_query['QueryTime'].iloc[0]

    # Combine data into a summary table
    summary = pd.DataFrame({
        'Time': client_query['QueryTime'] - startTime,
        'TimeoutRate': client_query['TimeoutCount'] / client_query['TotalCount'] * 100,
        'ServfailRate': client_query['ServfailCount'] / client_query['TotalCount'] * 100,
        'FailureRate': (client_query['ServfailCount'] + client_query['TimeoutCount']) / client_query['TotalCount'] * 100,
        'SucessRate': client_query['SuccessCount'] / client_query['TotalCount'] * 100,
        'AvgDelay': client_query['AvgDelay'],
        'ResolverCPU': np.nan * len(client_query),
        'AttackerCPU': np.nan * len(client_query),
        'AttackLossRate': np.nan * len(client_query),
        "AttackAvgDelay": np.nan * len(client_query),
        "AttackRate": np.nan * len(client_query) if isProgressive else None,
    })
    # Sort by Time just in case
    summary.sort_values(by='Time', inplace=True)
    attackStartTime = metadata.get("AttackStartTime", 0)
    attackDuration = metadata.get("AttackDuration", 0)

    # Fill ResolverCPU and AttackerCPU
    resolver_cpu['Time'] = resolver_cpu['TimeStamp'].apply(lambda x: round(x - startTime))
    attacker_cpu['Time'] = attacker_cpu['TimeStamp'].apply(lambda x: round(x - startTime))
    attacker_query['Time'] = attacker_query['QueryTime'].apply(lambda x: round(x - startTime))

    # if multiple Time exist, move forward with the first one or move backward with the last one
    for idx, row in resolver_cpu.iterrows():
        if idx > 0 and resolver_cpu.at[idx, "Time"] == resolver_cpu.at[idx - 1, "Time"]:
            resolver_cpu.at[idx, "Time"] += 1
    for idx, row in attacker_cpu.iterrows():
        if idx > 0 and attacker_cpu.at[idx, "Time"] == attacker_cpu.at[idx - 1, "Time"]:
            attacker_cpu.at[idx, "Time"] += 1

    for idx, row in attacker_query.iterrows():
        if idx > 0 and attacker_query.at[idx, "Time"] == attacker_query.at[idx - 1, "Time"]:
            attacker_query.at[idx, "Time"] += 1

    # drop duplicates
    resolver_cpu.drop_duplicates(subset=['Time'], keep='first', inplace=True)
    attacker_cpu.drop_duplicates(subset=['Time'], keep='first', inplace=True)
    attacker_query.drop_duplicates(subset=['Time'], keep='first', inplace=True)

    resolver_cpu.set_index('Time', inplace=True)
    attacker_cpu.set_index('Time', inplace=True)
    attacker_query.set_index('Time', inplace=True)

    for idx, row in summary.iterrows():
        if row['Time'] in resolver_cpu.index:
            summary.at[idx, 'ResolverCPU'] = resolver_cpu.at[row['Time'], 'CpuUsage']
        if row['Time'] in attacker_cpu.index:
            summary.at[idx, 'AttackerCPU'] = attacker_cpu.at[row['Time'], 'CpuUsage']
        if row['Time'] in attacker_query.index:
            summary.at[idx, 'AttackLossRate'] = attacker_query.at[row['Time'], 'TimeoutCount'] / attacker_query.at[row['Time'], 'TotalCount'] * 100
            summary.at[idx, 'AttackAvgDelay'] = attacker_query.at[row['Time'], 'AvgDelay']
        if isProgressive:
            elapsed = row['Time']
            if elapsed < attackStartTime or elapsed >= attackStartTime + attackDuration:
                summary.at[idx, 'AttackRate'] = 0
            else:
                attack_elapsed = elapsed - attackStartTime
                step_idx = int(attack_elapsed // stepDuration)
                if rateList and step_idx < len(rateList):
                    attack_rate = rateList[step_idx]
                else:
                    attack_rate = maximumRate
                summary.at[idx, 'AttackRate'] = attack_rate / maximumRate


    # Save summary table
    summary.to_csv(os.path.join(metadata_path, "summary.csv"), index=False)
    # log(f"Summary table saved to {os.path.join(metadata_path, 'summary.csv')}")

    return summary, metadata

# Some colors and linestyles
colors = {
    'DelayLabel': '#086EAC',
    'PercentageLabel': '#F27830',

    'Response Delay': '#086EAC',

    'Failure Rate': '#E92A33',
    'Loss Rate': '#E92A33',

    'Servfail Rate': '#222222',

    'Attack Rate': '#222222',

    'Resolver CPU Usage': '#FEA349',
    'Attacker CPU Usage': '#f27830',
    'Overload Attacker CPU Usage': '#9F6AA2',
}

linestyles = {
    'Response Delay': '-',
    'Attack Rate': ':',
}

def draw_graph(ax, ax_df, title, metadata=None, globalCpuMax=None, cpu_axis_mode="auto"):
    """Draws a graph with three y-axes: Loss Rate, Response Delay, and CPU Load."""
    df = ax_df.copy()
    # 1. Data preprocessing
    for col in ['ResolverCPU', 'AttackerCPU']:
        df[col] = df[col].interpolate()
    df['AttackRate'] = df['AttackRate'].fillna(0)
    x = df['Time']

    # 2. Calculate CPU tick upper bound
    # Docker reports CPU usage as "one fully used core = 100%"; containers with
    # multiple available cores can therefore exceed 100%. Keep and plot those
    # raw percentages so an 8-core authority can show up to ~800%.
    cpu_val = max(df['ResolverCPU'].max(), df['AttackerCPU'].max())
    cpuMax = min(((cpu_val // 200) + 1) * 200, 800)

    if globalCpuMax is not None:
        cpuMax = globalCpuMax

    # 3. Basic axis setup
    # Build title from metadata
    resolver_name = metadata.get("EvaluatedResolver", "???") if metadata else "???"
    resolver_ver = metadata.get("ResolverVersion", "?") if metadata else "?"
    bind_flags = metadata.get("BindFlags", "") if metadata else ""
    flags_suffix = f" [{bind_flags}]" if bind_flags else ""
    ax.set_title(f"ReTrap {title} {resolver_name} {resolver_ver}{flags_suffix}",
                 fontsize=12, fontweight="bold")
    ax.set_xlim(0, x.max())
    ax.grid(True)

    lastAx = ax

    # Determine layout mode
    res_high = df['ResolverCPU'].max() > 200
    atk_high = df['AttackerCPU'].max() > 150
    if cpu_axis_mode == "on":
        use_cpu_axis = True
    elif cpu_axis_mode == "off":
        use_cpu_axis = False
    else:
        use_cpu_axis = res_high or atk_high

    # CPU axis (only appears as third axis on right offset when load is high)
    ax_cpu = None
    if use_cpu_axis:
        ax_cpu = lastAx.twinx()
        lastAx = ax_cpu
        ax_cpu.yaxis.set_label_position("right")
        ax_cpu.yaxis.tick_right()
        ax_cpu.spines["right"].set_position(("axes", 1.0755))
        ax_cpu.grid(False)
        ax_cpu.set_ylabel('CPU Usage (%)', color=colors['Overload Attacker CPU Usage'])
    # Percentage axis (always on the right)
    percentage_ax = ax

    isServfail = (df['ServfailRate'] > 0).any()

    # 4. Core plotting logic

    resolver_cpu, attacker_cpu, failure_rate, loss_rate, servfail_rate = None, None, None, None, None
    if use_cpu_axis:
        resolver_on_cpu_axis = res_high or cpu_axis_mode == "on"
        if resolver_on_cpu_axis:
            if isServfail:
                percentage_ax.set_ylabel('Failure Rate (%)', color=colors['Servfail Rate'])
            else:
                percentage_ax.set_ylabel('Loss Rate (%)', color=colors['Loss Rate'])

            resolver_cpu = ax_cpu.fill_between(x, 0, df['ResolverCPU'], color=colors['Resolver CPU Usage'], label='Resolver CPU Usage', alpha=0.5, zorder=3)
        else:
            percentage_ax.set_ylabel('Percentage (%)', color=colors['PercentageLabel'])
            resolver_cpu = percentage_ax.fill_between(x, 0, df['ResolverCPU'], color=colors['Resolver CPU Usage'], label='Resolver CPU Usage', alpha=0.5, zorder=3)

        attacker_cpu = ax_cpu.fill_between(x, 0, df['AttackerCPU'], color=colors['Overload Attacker CPU Usage'], label='Attacker CPU Usage', alpha=0.5, zorder=5)

        if isServfail:
            failure_rate = ax_cpu.fill_between(x, 0, df['FailureRate'] / 100 * cpuMax , color=colors['Failure Rate'], label='Fail Rate', alpha=0.5, zorder=10)
            servfail_rate = ax_cpu.fill_between(x, 0, df['ServfailRate'] / 100 * cpuMax, facecolor='none',
            edgecolor=colors['Servfail Rate'], label='Servfail Rate', alpha=0.8, hatch='///', zorder=12)
        else:
            loss_rate = ax_cpu.fill_between(x, 0, df['FailureRate'] / 100 * cpuMax , color=colors['Loss Rate'], label='Loss Rate', alpha=0.5, zorder=10)
    else:
        percentage_ax.set_ylabel('Percentage (%)', color=colors['PercentageLabel'])
        resolver_cpu = percentage_ax.fill_between(x, 0, df['ResolverCPU'], color=colors['Resolver CPU Usage'], label='Resolver CPU Usage', alpha=0.5, zorder=3)
        attacker_cpu = percentage_ax.fill_between(x, 0, df['AttackerCPU'], color=colors['Attacker CPU Usage'], label='Attacker CPU Usage', alpha=0.5, zorder=5)

        if isServfail:
            failure_rate = percentage_ax.fill_between(x, 0, df['FailureRate'], color=colors['Failure Rate'], label='Fail Rate', alpha=0.5, zorder=10)
            servfail_rate = percentage_ax.fill_between(x, 0, df['ServfailRate'], facecolor='none',
            edgecolor=colors['Servfail Rate'], label='Servfail Rate', alpha=0.8, hatch='///', zorder=12)
        else:
            loss_rate = percentage_ax.fill_between(x, 0, df['FailureRate'], color=colors['Loss Rate'], label='Loss Rate', alpha=0.5, zorder=10)

    # Delay axis (always on the left)
    ax_delay = None
    if ax_cpu is not None:
        ax_delay = ax_cpu.twinx()
    else:
        ax_delay = ax.twinx()
    lastAx = ax_delay

    ax_delay.set_ylabel('Response Delay (s)', color=colors['DelayLabel'])
    avg_delay_line = ax_delay.plot(x, df['AvgDelay'], color=colors['Response Delay'], label='Response Delay', linestyle=linestyles['Response Delay'])

    # 5. Highlight failure period
    fail_mask = df['FailureRate'] > 0
    if fail_mask.any():
        ax.axvspan(df.loc[fail_mask, 'Time'].min()-1, df.loc[fail_mask, 'Time'].max()+1, color='red', alpha=0.1, zorder=30)

    # 6. Attack rate (hidden axis for annotation)
    ax_rate = lastAx.twinx()
    lastAx = ax_rate
    ax_rate.axis('off')
    atk_rate_line = ax_rate.plot(x, df['AttackRate'] * 100, color=colors['Attack Rate'], label='Attack Rate (QPS)', linestyle=linestyles['Attack Rate'])

    if metadata and metadata.get("IsProgressiveAttack"):
        for rate in sorted(df['AttackRate'].dropna().unique()):
            t = df.loc[df['AttackRate'] == rate, 'Time'].iloc[0]
            ax_rate.text(t+1, rate*100 + 1, f'{int(rate * metadata["ProgressiveMaximumRate"])}', fontsize=12, ha='left', va='bottom')

    # 7. Legend handling
    perc_plots = [p for p in [resolver_cpu, attacker_cpu, failure_rate, loss_rate, servfail_rate] if p is not None]
    val_plots = avg_delay_line + atk_rate_line

    leg_ax1 = lastAx.twinx()
    leg_ax2 = leg_ax1.twinx()
    lastAx = leg_ax2
    for l_ax in [leg_ax1, leg_ax2]: l_ax.axis('off')

    leg_ax1.legend(val_plots, [l.get_label() for l in val_plots], loc='upper left').set_zorder(100)
    leg_ax2.legend(perc_plots, [l.get_label() for l in perc_plots], loc='upper left', bbox_to_anchor=(0, 0.75)).set_zorder(100)

    # 8. Format ticks
    ax_delay.yaxis.set_label_position("left")
    ax_delay.yaxis.tick_left()
    ax_delay.set_ylim(0, 5.5)

    percentage_ax.set_yticks([0, 20, 40, 60, 80, 100])
    percentage_ax.set_yticklabels(percentage_ax.get_yticklabels(), rotation=90)
    percentage_ax.yaxis.set_label_position("right")
    percentage_ax.yaxis.tick_right()
    percentage_ax.set_ylim(0, 110)

    if ax_cpu is not None:
        ax_cpu.set_yticks([0, cpuMax * 0.25, cpuMax * 0.5, cpuMax * 0.75, cpuMax])
        ax_cpu.set_yticklabels(ax_cpu.get_yticklabels(), rotation=90)
        ax_cpu.yaxis.set_label_position("right")
        ax_cpu.yaxis.tick_right()
        ax_cpu.set_ylim(0, max(cpuMax * 1.1, cpu_val * 1.05))

    ax_rate.set_ylim(0, 110)

    # Auto x-axis tick step based on data duration
    duration = x.max()
    if duration <= 30:
        step = 5
    elif duration <= 60:
        step = 10
    elif duration <= 120:
        step = 15
    elif duration <= 300:
        step = 30
    else:
        step = 60
    ax.set_xticks(np.arange(0, duration + 1, step))
    ax.set_xlabel('Time (s)')

    return


VECTORS = [
    "rrsettrap", "nsectrap", "tagtrap",
    "cnametrap", "referraltrap", "delegationtrap",
]

VECTOR_LABELS = {
    "rrsettrap": "RRSetTrap",
    "nsectrap": "NSECTrap",
    "tagtrap": "TagTrap",
    "cnametrap": "CNAMETrap",
    "referraltrap": "ReferralTrap",
    "delegationtrap": "DelegationTrap",
}

COLORS = {
    "loss": "#E92A33",
    "servfail": "#222222",
    "delay": "#086EAC",
    "success": "#4CAF50",
    "attack_loss": "#F27830",
}


def load_csv(path):
    """Load a xeval CSV file, return DataFrame or None."""
    if not os.path.exists(path):
        return None
    try:
        df = pd.read_csv(path)
        if df.empty or "QueryTime" not in df.columns:
            return None
        return df
    except Exception:
        return None


def compute_metrics(df):
    """Compute time-series metrics from xeval CSV."""
    start = df["QueryTime"].iloc[0]
    total = df["TotalCount"]
    result = pd.DataFrame({
        "Time": df["QueryTime"] - start,
        "LossRate": (df["TimeoutCount"] / total * 100).clip(0, 100),
        "ServfailRate": (df["ServfailCount"] / total * 100).clip(0, 100),
        "FailureRate": ((df["TimeoutCount"] + df["ServfailCount"]) / total * 100).clip(0, 100),
        "SuccessRate": (df["SuccessCount"] / total * 100).clip(0, 100),
        "AvgDelay": df["AvgDelay"],
    })
    return result


def _draw_vector_legacy(ax, data_dir, vector_name, title=None):
    """Legacy 2-axis plot (delay + failure rate) when no metadata.json."""
    client_path = os.path.join(data_dir, "client_query.csv")
    baseline_path = os.path.join(data_dir, "baseline.csv")

    client = load_csv(client_path)
    baseline = load_csv(baseline_path)

    if client is None:
        ax.text(0.5, 0.5, f"No data: {vector_name}",
                ha="center", va="center", transform=ax.transAxes, fontsize=12)
        ax.set_title(title or vector_name)
        return

    cm = compute_metrics(client)

    if title is None:
        title = VECTOR_LABELS.get(vector_name, vector_name)

    # Read BindFlags from metadata if available
    metadata_path = os.path.join(data_dir, "metadata.json")
    if os.path.exists(metadata_path):
        try:
            with open(metadata_path) as f:
                meta = json.load(f)
            bind_flags = meta.get("BindFlags", "")
            if bind_flags:
                title = f"{title} [{bind_flags}]"
        except Exception:
            pass

    # Left axis: Response Delay
    ax.set_xlabel("Time (s)")
    ax.set_ylabel("Response Delay (s)", color=COLORS["delay"])
    ax.tick_params(axis="y", labelcolor=COLORS["delay"])
    delay_line = ax.plot(cm["Time"], cm["AvgDelay"],
                         color=COLORS["delay"], label="Response Delay", linewidth=1.2)
    ax.set_ylim(0, max(cm["AvgDelay"].max() * 1.2, 1.0))
    ax.set_xlim(0, cm["Time"].max())

    # Right axis: Failure Rate
    ax2 = ax.twinx()
    ax2.set_ylabel("Failure Rate (%)", color=COLORS["loss"])
    ax2.tick_params(axis="y", labelcolor=COLORS["loss"])

    has_servfail = (cm["ServfailRate"] > 0).any()

    loss_fill = ax2.fill_between(cm["Time"], 0, cm["FailureRate"],
                                 color=COLORS["loss"], alpha=0.3, label="Failure Rate")
    if has_servfail:
        sf_fill = ax2.fill_between(cm["Time"], 0, cm["ServfailRate"],
                                   facecolor="none", edgecolor=COLORS["servfail"],
                                   hatch="///", alpha=0.6, label="SERVFAIL Rate")

    ax2.set_ylim(0, 110)
    ax2.set_yticks([0, 20, 40, 60, 80, 100])

    # Highlight attack period (where failure > 0)
    fail_mask = cm["FailureRate"] > 0
    if fail_mask.any():
        t_start = cm.loc[fail_mask, "Time"].min()
        t_end = cm.loc[fail_mask, "Time"].max()
        ax.axvspan(t_start - 0.5, t_end + 0.5, color="red", alpha=0.05)

    # Baseline reference line
    if baseline is not None:
        bm = compute_metrics(baseline)
        avg_baseline_delay = bm["AvgDelay"].mean()
        ax.axhline(y=avg_baseline_delay, color=COLORS["delay"],
                    linestyle="--", alpha=0.5, linewidth=0.8)

    # Legend
    handles = delay_line + [loss_fill]
    labels = ["Response Delay", "Failure Rate"]
    if has_servfail:
        handles.append(sf_fill)
        labels.append("SERVFAIL Rate")
    ax2.legend(handles, labels, loc="upper left", fontsize=8)

    ax.set_title(title, fontweight="bold")
    ax.grid(True, alpha=0.3)


def draw_vector(ax, data_dir, vector_name, title=None, cpu_axis_mode="auto", cpu_max=None):
    """Draw a single vector's attack result on the given axes.

    Uses draw_graph below when metadata.json exists (rich 3-axis chart with
    CPU, attack rate, failure rate, delay). Otherwise falls back to the legacy
    2-axis plot.
    """
    metadata_path = os.path.join(data_dir, "metadata.json")

    if title is None:
        title = VECTOR_LABELS.get(vector_name, vector_name)

    if HAS_XGRAPHER and os.path.exists(metadata_path):
        # Check that all required CSVs exist
        try:
            summary, metadata = generate_summary_table(metadata_path)
            draw_graph(ax, summary, title, metadata, globalCpuMax=cpu_max, cpu_axis_mode=cpu_axis_mode)
            return
        except Exception as e:
            print(f"Warning: the 3-axis chart failed for {vector_name}: {e}", file=sys.stderr)
            print(f"Falling back to legacy plot.", file=sys.stderr)

    # Fallback: legacy 2-axis plot
    _draw_vector_legacy(ax, data_dir, vector_name, title)


def plot_single_vector(data_dir, vector_name, save_path=None, cpu_axis_mode="auto", cpu_max=None):
    """Plot a single vector result."""
    fig, ax = plt.subplots(figsize=(7, 3.5))
    draw_vector(ax, data_dir, vector_name, cpu_axis_mode=cpu_axis_mode, cpu_max=cpu_max)
    plt.tight_layout()
    if save_path:
        plt.savefig(save_path, dpi=150, bbox_inches="tight")
        print(f"Saved to {save_path}")
    else:
        plt.show()


def plot_all_vectors(base_dir, save_path=None, cpu_axis_mode="auto", cpu_max=None):
    """Plot all available vectors in a grid, using the latest run for each."""
    available = []
    for v in VECTORS:
        vdir = find_latest_run(base_dir, v)
        if vdir is not None:
            available.append((v, vdir))

    if not available:
        print(f"No vector data found in {base_dir}")
        return

    n = len(available)
    cols = 2 if n > 1 else 1
    rows = (n + cols - 1) // cols
    fig, axes = plt.subplots(rows, cols, figsize=(7 * cols, 3.5 * rows), squeeze=False)

    for i, (v, vdir) in enumerate(available):
        r, c = divmod(i, cols)
        draw_vector(axes[r][c], vdir, v, cpu_axis_mode=cpu_axis_mode, cpu_max=cpu_max)

    # Hide unused axes
    for i in range(n, rows * cols):
        r, c = divmod(i, cols)
        axes[r][c].set_visible(False)

    plt.tight_layout()

    if save_path:
        plt.savefig(save_path, dpi=150, bbox_inches="tight")
        print(f"Saved to {save_path}")
    else:
        plt.show()


def live_monitor(data_dir, vector_name, interval=2, cpu_axis_mode="auto", cpu_max=None):
    """Live-refresh plot while attack is running."""
    matplotlib.use("TkAgg")
    plt.ion()
    fig, ax = plt.subplots(figsize=(10, 4))

    print(f"Live monitoring: {data_dir} (refresh every {interval}s, Ctrl+C to stop)")
    try:
        while True:
            ax.clear()
            # Need to recreate twin axis each time
            for child_ax in fig.axes[1:]:
                child_ax.remove()
            draw_vector(ax, data_dir, vector_name,
                        title=f"{VECTOR_LABELS.get(vector_name, vector_name)} (LIVE)",
                        cpu_axis_mode=cpu_axis_mode, cpu_max=cpu_max)
            fig.canvas.draw()
            fig.canvas.flush_events()
            plt.pause(interval)
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        plt.ioff()
        plt.show()


def find_latest_run(base_dir, vector_name):
    """Find the latest run directory for a given vector.

    Searches for directories matching `<vector>_<timestamp>` or `<vector>`
    (backward compat), returns the path of the most recent one.
    """
    candidates = []

    # Pattern: <vector>_YYYYMMDD_HHMMSS
    pattern = re.compile(rf"^{re.escape(vector_name)}_\d{{8}}_\d{{6}}$")
    # Exact match (backward compat)
    exact = os.path.join(base_dir, vector_name)

    if os.path.isdir(exact):
        candidates.append(exact)

    try:
        for entry in os.listdir(base_dir):
            if pattern.match(entry):
                candidates.append(os.path.join(base_dir, entry))
    except OSError:
        pass

    if not candidates:
        return None

    # Sort by name (timestamp suffix is lexicographically sortable), newest first
    candidates.sort(key=lambda p: os.path.basename(p), reverse=True)
    return candidates[0]


def detect_vector_name(path):
    """Try to detect vector name from directory path, stripping timestamp suffix."""
    basename = os.path.basename(os.path.normpath(path))
    # Strip timestamp suffix: delegationtrap_20260601_143000 -> delegationtrap
    name = re.sub(r'_\d{8}_\d{6}$', '', basename)
    if name in VECTORS:
        return name
    return basename


def main():
    parser = argparse.ArgumentParser(
        description="ReTrap — visualize the results of one run or of all runs in a directory")
    parser.add_argument("path", nargs="?", default="data/bind",
                        help="Path to a run directory or to the directory holding the runs (default: data/bind)")
    parser.add_argument("--live", action="store_true", help="Enable live monitoring mode (auto-refresh)")
    parser.add_argument("--interval", type=float, default=2, help="Live refresh interval in seconds (default: 2)")
    parser.add_argument("--save", type=str, default=None, help="Save plot to file instead of showing (e.g. result.pdf)")
    parser.add_argument("--cpu-axis-mode", choices=["auto", "on", "off"], default="auto",
                        help="CPU axis mode for rich plots: auto detects high CPU, on always uses a separate CPU axis, off keeps CPU on the percentage axis (default: auto)")
    parser.add_argument("--cpu-max", type=float, default=None,
                        help="Explicit CPU axis maximum for rich plots, e.g. 800 for an 8-core authority")
    args = parser.parse_args()

    path = args.path

    # Determine if path is a single vector or parent directory
    has_client_csv = os.path.exists(os.path.join(path, "client_query.csv"))
    has_metadata = os.path.exists(os.path.join(path, "metadata.json"))

    # Check for subdirectories matching vector names (with or without timestamp)
    pattern = re.compile(r'^(' + '|'.join(VECTORS) + r')(_\d{8}_\d{6})?$')
    try:
        has_subdirs = any(pattern.match(d) for d in os.listdir(path))
    except OSError:
        has_subdirs = False

    if has_client_csv or has_metadata:
        # Single vector directory
        vector_name = detect_vector_name(path)
        if args.live:
            live_monitor(path, vector_name, args.interval, args.cpu_axis_mode, args.cpu_max)
        else:
            plot_single_vector(path, vector_name, args.save, args.cpu_axis_mode, args.cpu_max)
    elif has_subdirs:
        # Parent directory with multiple vectors
        if args.live:
            print("Live mode only works with a single vector directory.")
            print(f"Try: python3 {sys.argv[0]} --live {path}/<vector_name>")
            sys.exit(1)
        plot_all_vectors(path, args.save, args.cpu_axis_mode, args.cpu_max)
    else:
        print(f"No xeval CSV data found in: {path}")
        print("Expected either client_query.csv/metadata.json or subdirectories named: " + ", ".join(VECTORS))
        sys.exit(1)


if __name__ == "__main__":
    main()
