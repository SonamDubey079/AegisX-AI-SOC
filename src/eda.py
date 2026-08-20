import os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns

# Set global publication/presentation quality styling
plt.style.use('dark_background')
plt.rcParams['font.sans-serif'] = 'DejaVu Sans'
plt.rcParams['axes.edgecolor'] = '#444444'
plt.rcParams['axes.linewidth'] = 1.2

def run_exploratory_data_analysis(data_path="data/security_logs.csv", output_dir="data/eda_plots"):
    """
    Executes professional, enterprise-grade Exploratory Data Analysis (EDA)
    on the 105,000 security logs dataset and outputs publication-quality visualizations.
    """
    print(f"[*] Loading dataset from '{data_path}'...")
    df = pd.read_csv(data_path)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    
    os.makedirs(output_dir, exist_ok=True)
    print(f"[*] Generating EDA visualizations in '{output_dir}/'...")

    # Palette setup
    palette = sns.color_palette("muted")
    accent_red = "#FF4B4B"
    accent_blue = "#00D4FF"

    # -------------------------------------------------------------
    # 1. Attack Distribution Plot
    # -------------------------------------------------------------
    plt.figure(figsize=(12, 6))
    atk_counts = df['attack_type'].value_counts()
    ax = sns.barplot(x=atk_counts.values, y=atk_counts.index, palette="mako")
    plt.title("Security Event Class Distribution (105,000 Records)", fontsize=14, fontweight='bold', pad=15)
    plt.xlabel("Total Telemetry Event Count", fontsize=12)
    plt.ylabel("Attack Type / Category", fontsize=12)
    
    # Add exact counts on bars
    for i, v in enumerate(atk_counts.values):
        ax.text(v + 500, i, f"{v:,} ({v/len(df)*100:.2f}%)", va='center', color='white', fontweight='bold')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "1_attack_distribution.png"), dpi=300)
    plt.close()
    print("[+] Saved 1_attack_distribution.png")

    # -------------------------------------------------------------
    # 2. Numerical Feature Correlation Matrix Heatmap
    # -------------------------------------------------------------
    plt.figure(figsize=(10, 8))
    num_cols = [
        'failed_attempts', 'session_duration', 'login_time', 
        'vpn_detection', 'tor_detection', 'mfa_used', 
        'device_risk', 'historical_behaviour_score', 'label'
    ]
    corr = df[num_cols].corr()
    
    sns.heatmap(corr, annot=True, fmt=".2f", cmap="coolwarm", vmin=-1, vmax=1, linewidths=0.5)
    plt.title("Numerical Feature Correlation Matrix Heatmap", fontsize=14, fontweight='bold', pad=15)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "2_correlation_matrix.png"), dpi=300)
    plt.close()
    print("[+] Saved 2_correlation_matrix.png")

    # -------------------------------------------------------------
    # 3. Security Event Timeline & Attack Spike Analysis
    # -------------------------------------------------------------
    df['date'] = df['timestamp'].dt.date
    timeline_df = df.groupby(['date', 'label']).size().unstack(fill_value=0)
    
    plt.figure(figsize=(14, 6))
    plt.plot(timeline_df.index, timeline_df[0], label="Normal Activity (Left Axis)", color=accent_blue, linewidth=2)
    plt.ylabel("Normal Events Daily Volume", color=accent_blue, fontsize=12)
    
    ax2 = plt.gca().twinx()
    ax2.plot(timeline_df.index, timeline_df[1], label="Attack Injections (Right Axis)", color=accent_red, linewidth=2.5, linestyle="--")
    ax2.set_ylabel("Malicious Events Daily Volume", color=accent_red, fontsize=12)
    
    plt.title("30-Day Enterprise Security Telemetry Timeline", fontsize=14, fontweight='bold', pad=15)
    plt.xlabel("Date", fontsize=12)
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "3_timeline_analysis.png"), dpi=300)
    plt.close()
    print("[+] Saved 3_timeline_analysis.png")

    # -------------------------------------------------------------
    # 4. Hourly Login Frequency vs Anomaly Rate
    # -------------------------------------------------------------
    plt.figure(figsize=(12, 5))
    hourly_df = df.groupby(['login_time', 'label']).size().unstack(fill_value=0)
    hourly_df.plot(kind='bar', stacked=True, color=[accent_blue, accent_red], figsize=(12, 5), ax=plt.gca())
    
    plt.title("Access Event Frequency by Hour of Day (0 - 23)", fontsize=14, fontweight='bold', pad=15)
    plt.xlabel("Hour of Day (UTC)", fontsize=12)
    plt.ylabel("Event Count", fontsize=12)
    plt.legend(["Normal (0)", "Anomaly (1)"], loc="upper left")
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "4_login_frequency_hourly.png"), dpi=300)
    plt.close()
    print("[+] Saved 4_login_frequency_hourly.png")

    # -------------------------------------------------------------
    # 5. User Behavioral Feature Distributions (Box / Violin Plots)
    # -------------------------------------------------------------
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    
    sns.boxplot(data=df, x='label', y='failed_attempts', ax=axes[0, 0], palette=[accent_blue, accent_red])
    axes[0, 0].set_title("Failed Attempts by Label", fontweight='bold')
    
    sns.boxplot(data=df, x='label', y='device_risk', ax=axes[0, 1], palette=[accent_blue, accent_red])
    axes[0, 1].set_title("Device Risk Score by Label", fontweight='bold')
    
    sns.boxplot(data=df, x='label', y='session_duration', ax=axes[1, 0], palette=[accent_blue, accent_red])
    axes[1, 0].set_title("Session Duration (Seconds) by Label", fontweight='bold')
    
    sns.boxplot(data=df, x='label', y='historical_behaviour_score', ax=axes[1, 1], palette=[accent_blue, accent_red])
    axes[1, 1].set_title("Historical Trust Score by Label", fontweight='bold')
    
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "5_user_behavior_distributions.png"), dpi=300)
    plt.close()
    print("[+] Saved 5_user_behavior_distributions.png")

    # -------------------------------------------------------------
    # 6. Country & Geo-location Attack Concentration
    # -------------------------------------------------------------
    plt.figure(figsize=(12, 6))
    geo_df = df.groupby(['country', 'label']).size().unstack(fill_value=0)
    geo_df.plot(kind='bar', stacked=True, color=[accent_blue, accent_red], figsize=(12, 6), ax=plt.gca())
    
    plt.title("Geographic Access Telemetry Distribution by Country", fontsize=14, fontweight='bold', pad=15)
    plt.xlabel("Origin Country", fontsize=12)
    plt.ylabel("Event Count", fontsize=12)
    plt.xticks(rotation=45)
    plt.legend(["Normal (0)", "Anomaly (1)"], loc="upper right")
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, "6_country_geo_distribution.png"), dpi=300)
    plt.close()
    print("[+] Saved 6_country_geo_distribution.png")

    # -------------------------------------------------------------
    # 7. Statistical Summary Export
    # -------------------------------------------------------------
    print("\n" + "="*70)
    print("                 STATISTICAL SUMMARY & METRIC TABLE")
    print("="*70)
    summary_stats = df.groupby('label')[num_cols[:-1]].agg(['mean', 'std', 'median']).T
    print(summary_stats)
    print("="*70)
    
    summary_stats.to_csv(os.path.join(output_dir, "statistical_summary.csv"))
    print(f"[+] Exported statistical summary to '{output_dir}/statistical_summary.csv'.")
    print("[*] EDA Phase complete!")

if __name__ == "__main__":
    run_exploratory_data_analysis()
