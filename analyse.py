import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import glob
import os
import numpy as np


def find_all_matrix_csvs():
    files = glob.glob('matrix_*.csv')
    if not files:
        print("No 'matrix_*.csv' files found.")
        return []
    print(f"Found {len(files)} CSV files to process.")
    return files

def load_data_with_metadata(filename):
    metadata = {}
    try:
        with open(filename, 'r') as f:
            for i in range(4):
                line = f.readline().strip()
                if line and ',' in line and "Metadata" not in line:
                    key, val = line.split(',')
                    metadata[key] = val.strip()
        
        df = pd.read_csv(filename, skiprows=5, index_col=0)
        
        df.index = df.index.astype(str).str.rstrip('%').astype(float)
        df.columns = df.columns.astype(str).str.rstrip('%').astype(float)
        
        df = df.applymap(lambda x: float(str(x).rstrip('%')))
        
        return df, metadata
        
    except Exception as e:
        print(f"Error parsing file '{filename}': {e}")
        return None, None

def plot_heatmap(df, metadata, filename_source):
    if df is None or not metadata: return
    
    X_LIMIT_MAX = 50.0 # TODO Change this value to adjust the max Loss Rate shown
    df_plot = df.loc[:, df.columns <= X_LIMIT_MAX]
    if df_plot.empty:
        print(f"[{filename_source}] Warning: All data columns were filtered out (Loss Rate > {X_LIMIT_MAX}%). Skipping heatmap.")
        return

    cap = metadata.get('Capacity', 'unknown')
    raw_rate = metadata.get('Design Rate', '0')
    rate_pct = float(raw_rate) * 100
    iblt_size = metadata.get('IBLT Size', '?')
    output_filename = f"heatmap_{cap}_{raw_rate}.png"
    
    plt.figure(figsize=(14, 11))
    ax = sns.heatmap(df_plot, annot=True, fmt=".2f", cmap="Reds", 
                     cbar_kws={'label': 'Undecodable Packets (%)'},
                     linewidths=.5, annot_kws={"size": 9})
    
    plt.suptitle(f'Phase Diagram: IBLT Decodability (Heatmap, Loss Rate $\leq$ {X_LIMIT_MAX:.1f}%)', 
                 fontsize=22, weight='bold', y=0.96)
    
    footer_text = (f"SIMULATION PARAMETERS:   Capacity: {cap} Packets   |   "
                   f"Design Rate: {rate_pct:.1f}%   |   IBLT Size: {iblt_size} cells")
    
    plt.figtext(0.5, 0.02, footer_text, ha='center', fontsize=14, fontname='monospace',
                bbox={"facecolor":"#f0f0f0", "alpha":1.0, "pad":10, "edgecolor":"gray"})
    
    plt.xlabel('Loss Rate (%)', fontsize=14, labelpad=10)
    plt.ylabel('Malicious Traffic (%)', fontsize=14, labelpad=10)
    plt.gca().invert_yaxis()
    plt.tight_layout(rect=[0, 0.08, 1, 0.95])
    
    plt.savefig(output_filename, dpi=300)
    print(f"[{filename_source}] -> Saved {output_filename}")
    plt.close()

def plot_contour_map(df, metadata, filename_source):
    if df is None or not metadata: return
    
    X_LIMIT_MAX = 50.0 # TODO Change this value to adjust the max Loss Rate shown
    df_plot = df.loc[:, df.columns <= X_LIMIT_MAX]
    if df_plot.empty:
        print(f"[{filename_source}] Warning: All data columns were filtered out (Loss Rate > {X_LIMIT_MAX}%). Skipping contour map.")
        return

    cap = metadata.get('Capacity', 'unknown')
    raw_rate = metadata.get('Design Rate', '0')
    rate_pct = float(raw_rate) * 100
    iblt_size = metadata.get('IBLT Size', '?')
    output_filename = f"contour_{cap}_{raw_rate}.png"
    
    plt.figure(figsize=(14, 11))
    X, Y = np.meshgrid(df_plot.columns.values, df_plot.index.values)
    Z = df_plot.values
    
    contour = plt.contourf(X, Y, Z, levels=np.linspace(Z.min(), Z.max(), 10), cmap="Reds", extend='both')
    
    plt.colorbar(contour, label='Undecodable Packets (%)')
    
    plt.suptitle(f'Phase Diagram: IBLT Decodability (Contour Map, Loss Rate $\leq$ {X_LIMIT_MAX:.1f}%)', 
                 fontsize=22, weight='bold', y=0.96)
    
    footer_text = (f"SIMULATION PARAMETERS:   Capacity: {cap} Packets   |   "
                   f"Design Rate: {rate_pct:.1f}%   |   IBLT Size: {iblt_size} cells")
    
    plt.figtext(0.5, 0.02, footer_text, ha='center', fontsize=14, fontname='monospace',
                bbox={"facecolor":"#f0f0f0", "alpha":1.0, "pad":10, "edgecolor":"gray"})
    
    plt.xlabel('Loss Rate (%)', fontsize=14, labelpad=10)
    plt.ylabel('Malicious Traffic (%)', fontsize=14, labelpad=10)
    plt.gca().invert_yaxis() 
    
    plt.xlim(df_plot.columns.min(), df_plot.columns.max())
    plt.ylim(df_plot.index.max(), df_plot.index.min())
    
    plt.tight_layout(rect=[0, 0.08, 1, 0.95])
    
    plt.savefig(output_filename, dpi=300)
    print(f"[{filename_source}] -> Saved {output_filename}")
    plt.close()

def plot_2d_lines(df, metadata, filename_source):
    if df is None or not metadata:
        return
    
    # Take only first 14 columns (Loss Rates) ---
    NUM_COLUMNS = 14
    df_plot = df.iloc[:, :NUM_COLUMNS]
    
    if df_plot.empty:
        print(f"[{filename_source}] Warning: No data available for 2D line plot.")
        return
    
    MAX_MALICIOUS = 13.0
    df_plot = df_plot.loc[df_plot.index <= MAX_MALICIOUS]
    
    if df_plot.empty:
        print(f"[{filename_source}] Warning: No data available for Malicious Traffic <= {MAX_MALICIOUS}%.")
        return
    
    cap = metadata.get('Capacity', 'unknown')
    raw_rate = metadata.get('Design Rate', '0')
    rate_pct = float(raw_rate) * 100
    iblt_size = metadata.get('IBLT Size', '?')
    
    output_filename = f"lineplot_{cap}_{raw_rate}.png"
    
    plt.figure(figsize=(14, 10))
    
    colors = sns.color_palette("husl", len(df_plot.columns))
    
    for idx, (loss_rate, col) in enumerate(df_plot.items()):
        plt.plot(df_plot.index,
                col.values,
                marker='o', 
                markersize=6,
                linewidth=2.5,
                label=f'Loss Rate: {loss_rate:.1f}%',
                color=colors[idx],
                alpha=0.85)
    
    plt.suptitle(f'Attack Impact Analysis\n(Undecodable Rate vs Attack Volume)', 
                fontsize=22, weight='bold', y=0.96)
    
    footer_text = (f"SIMULATION PARAMETERS: Capacity: {cap} Packets | "
                   f"Design Rate: {rate_pct:.1f}% | IBLT Size: {iblt_size} cells")
    plt.figtext(0.5, 0.02, footer_text, ha='center', fontsize=14, 
                fontname='monospace',
                bbox={"facecolor":"#f0f0f0", "alpha":1.0, "pad":10, "edgecolor":"gray"})
    
    plt.xlabel('Malicious Traffic (%)', fontsize=16, labelpad=10, weight='bold')
    plt.ylabel('Undecodable Flow (%)', fontsize=16, labelpad=10, weight='bold')
    
    plt.grid(True, alpha=0.3, linestyle='--', linewidth=0.8)
    
    # Legend
    plt.legend(title='Network Conditions', 
              fontsize=11, 
              title_fontsize=13,
              loc='best',
              frameon=True,
              shadow=True,
              fancybox=True,
              ncol=2)
    
    x_min = df_plot.index.min()
    x_max = df_plot.index.max()
    x_range = x_max - x_min
    gap = x_range * 0.02
    
    plt.xlim(x_min - gap, x_max)
    
    y_max = df_plot.values.max()
    plt.ylim(0, y_max * 1.05)
    
    plt.xticks(fontsize=12)
    plt.yticks(fontsize=12)
    
    plt.tight_layout(rect=[0, 0.08, 1, 0.95])
    
    plt.savefig(output_filename, dpi=300, bbox_inches='tight')
    print(f"[{filename_source}] -> Saved {output_filename}")
    plt.close()
    
def main():
    csv_files = find_all_matrix_csvs()
    
    for csv_file in csv_files:
        df, metadata = load_data_with_metadata(csv_file)
        if df is not None:
            plot_heatmap(df, metadata, csv_file)
            plot_contour_map(df, metadata, csv_file)
            plot_2d_lines(df, metadata, csv_file)

if __name__ == "__main__":
    main()