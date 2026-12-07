"""
MiniSOC — Train the Isolation Forest baseline model.

Usage:
    # Synthetic baseline (default, no capture needed):
    python3 models/train.py

    # Train on real traffic you captured yourself (CSV with columns:
    # packet_size, packets_per_second, unique_ports, connection_count):
    python3 models/train.py --csv path/to/real_baseline.csv
"""

import argparse
import sys
import os
import pandas as pd

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detector.anomaly_detector import train_model, FEATURE_COLUMNS
from simulator.traffic_generator import generate_baseline_features


def main():
    parser = argparse.ArgumentParser(description="Train MiniSOC's Isolation Forest baseline.")
    parser.add_argument("--csv", help="Path to a CSV of real baseline traffic features", default=None)
    parser.add_argument("--samples", type=int, default=2000,
                         help="Number of synthetic samples to generate if --csv is not given")
    parser.add_argument("--contamination", type=float, default=0.05,
                         help="Expected proportion of outliers in the baseline data")
    args = parser.parse_args()

    if args.csv:
        df = pd.read_csv(args.csv)
        missing = [c for c in FEATURE_COLUMNS if c not in df.columns]
        if missing:
            raise ValueError(f"CSV is missing required columns: {missing}")
        baseline = df[FEATURE_COLUMNS].to_dict(orient="records")
        print(f"Training on {len(baseline)} real samples from {args.csv}")
    else:
        baseline = generate_baseline_features(args.samples)
        print(f"Training on {len(baseline)} synthetic samples")

    train_model(baseline, contamination=args.contamination)


if __name__ == "__main__":
    main()
