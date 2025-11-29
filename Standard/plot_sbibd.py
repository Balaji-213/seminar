#!/usr/bin/env python3
import argparse, re, glob, os
import pandas as pd
import matplotlib.pyplot as plt

def parse_sbibd_logs(log_dir):
    """
    Expects files like:
      logs_sbibd_k3.txt
      logs_sbibd_k5.txt
      logs_sbibd_k7.txt
    We compute v = k^2 + k + 1. We sum all 'X.XXXX seconds' occurrences as total_time.
    """
    pattern = os.path.join(log_dir, "logs_sbibd_k*.txt")
    rows = []
    for path in glob.glob(pattern):
        name = os.path.basename(path)
        m = re.search(r"logs_sbibd_k(\d+)", name)
        if not m:
            continue
        k = int(m.group(1))
        v = k*k + k + 1

        txt = open(path, "r", errors="ignore").read()
        times = [float(x) for x in re.findall(r"([0-9.]+) seconds", txt)]
        total = sum(times) if times else None
        rows.append({"file": name, "k": k, "v": v, "total_time": total})
    df = pd.DataFrame(rows).dropna().sort_values("v")
    return df

def main():
    ap = argparse.ArgumentParser(description="Plot SBIBD-based KA runtime vs group size v")
    ap.add_argument("--logs", default=".", help="Directory containing logs_sbibd_k*.txt")
    ap.add_argument("--out_csv", default="sbibd_results.csv", help="Output CSV path")
    ap.add_argument("--out_png", default="sbibd_runtime.png", help="Output PNG path")
    args = ap.parse_args()

    df = parse_sbibd_logs(args.logs)
    if df.empty:
        raise SystemExit("No SBIBD logs found. Expected logs_sbibd_k*.txt in --logs.")

    df.to_csv(args.out_csv, index=False)
    print(f"Saved CSV: {args.out_csv}")

    plt.figure()
    plt.plot(df["v"], df["total_time"], "-o")
    plt.xlabel("Group Size v (participants)")
    plt.ylabel("Total Time (s)")
    plt.title("SBIBD-based Group KA: Runtime vs Group Size")
    plt.grid(True, linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig(args.out_png, dpi=200)
    print(f"Saved figure: {args.out_png}")
    plt.show()

if __name__ == "__main__":
    main()
