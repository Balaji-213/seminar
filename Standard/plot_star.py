#!/usr/bin/env python3
import argparse, re, glob, os
import pandas as pd
import matplotlib.pyplot as plt

def parse_star_logs(log_dir):
    """
    Expects files like:
      logs_star_8.txt
      logs_star_8_trial_2.txt
      logs_star_16.txt
      ...
    Extracts all phase times like '... done in X.XXXX seconds' and sums them as total_time.
    """
    pattern = os.path.join(log_dir, "logs_star_*.txt")
    rows = []
    for path in glob.glob(pattern):
        name = os.path.basename(path)
        # group size from filename
        m = re.search(r"logs_star_(\d+)", name)
        if not m:
            continue
        group_size = int(m.group(1))

        txt = open(path, "r", errors="ignore").read()
        times = [float(x) for x in re.findall(r"done in ([0-9.]+) seconds", txt)]
        total = sum(times) if times else None
        rows.append({"file": name, "group_size": group_size, "total_time": total})
    df = pd.DataFrame(rows).dropna().sort_values(["group_size", "file"])
    return df

def main():
    ap = argparse.ArgumentParser(description="Plot Star (Authenticated KEM) runtime vs group size")
    ap.add_argument("--logs", default=".", help="Directory containing logs_star_*.txt")
    ap.add_argument("--out_csv", default="star_results.csv", help="Output CSV path")
    ap.add_argument("--out_png", default="star_runtime.png", help="Output PNG path")
    args = ap.parse_args()

    df = parse_star_logs(args.logs)
    if df.empty:
        raise SystemExit("No star logs found. Expected files like logs_star_8.txt in --logs.")

    # Aggregate by group size (mean & std across trials)
    agg = df.groupby("group_size")["total_time"].agg(["mean", "std"]).reset_index()

    # Save CSV
    agg.to_csv(args.out_csv, index=False)
    print(f"Saved CSV: {args.out_csv}")

    # Plot
    plt.figure()
    plt.errorbar(agg["group_size"], agg["mean"], yerr=agg["std"], fmt="-o", capsize=4)
    plt.xlabel("Group Size (members)")
    plt.ylabel("Total Time (s)")
    plt.title("Star Authenticated KEM: Runtime vs Group Size")
    plt.grid(True, linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig(args.out_png, dpi=200)
    print(f"Saved figure: {args.out_png}")
    plt.show()

if __name__ == "__main__":
    main()
