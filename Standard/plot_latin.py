#!/usr/bin/env python3
import argparse, re, glob, os
import pandas as pd
import matplotlib.pyplot as plt

def parse_latin_logs(log_dir):
    """
    Expects one or many files like:
      latin_logs.txt
      latin_logs_trail_2.txt
      latin_logs_trail_3.txt
    Each file contains repeated blocks:
      'Testing with N users'
      ...
      'Protocol completed in X.XXXX seconds'
    We aggregate across all files by group_size.
    """
    pattern = os.path.join(log_dir, "latin_logs*.txt")
    all_rows = []
    for path in glob.glob(pattern):
        name = os.path.basename(path)
        txt = open(path, "r", errors="ignore").read()
        sizes = [int(x) for x in re.findall(r"Testing with (\d+) users", txt)]
        times = [float(x) for x in re.findall(r"completed in ([0-9.]+) seconds", txt)]
        if sizes and times and len(sizes) == len(times):
            for n, t in zip(sizes, times):
                all_rows.append({"file": name, "group_size": n, "total_time": t})
    df = pd.DataFrame(all_rows)
    return df

def main():
    ap = argparse.ArgumentParser(description="Plot Latin-Square LBLS-KA runtime vs group size")
    ap.add_argument("--logs", default=".", help="Directory containing latin_logs*.txt")
    ap.add_argument("--out_csv", default="latin_results.csv", help="Output CSV path")
    ap.add_argument("--out_png", default="latin_runtime.png", help="Output PNG path")
    args = ap.parse_args()

    df = parse_latin_logs(args.logs)
    if df.empty:
        raise SystemExit("No Latin logs found. Expected latin_logs*.txt in --logs.")

    agg = df.groupby("group_size")["total_time"].agg(["mean", "std"]).reset_index()
    agg.to_csv(args.out_csv, index=False)
    print(f"Saved CSV: {args.out_csv}")

    plt.figure()
    plt.errorbar(agg["group_size"], agg["mean"], yerr=agg["std"], fmt="-o", capsize=4)
    plt.xlabel("Group Size (users)")
    plt.ylabel("Total Time (s)")
    plt.title("Latin-Square LBLS-KA: Runtime vs Group Size")
    plt.grid(True, linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig(args.out_png, dpi=200)
    print(f"Saved figure: {args.out_png}")
    plt.show()

if __name__ == "__main__":
    main()
