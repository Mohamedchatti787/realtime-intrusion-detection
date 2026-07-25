"""
Replays CICIDS2017 traffic records as a live stream onto a Redpanda/Kafka
topic, one message per network flow, with randomized timing so it looks
like live traffic rather than a batch dump.

Each message includes the original "true_label" (kept only for the
dashboard's ground-truth comparison / demo narration — the consumer's
classifier does NOT see this field, it only sees the numeric feature
columns, exactly like a real deployment would).

Usage:
    python producer/stream_traffic.py --limit 5000
    python producer/stream_traffic.py --limit 5000 --inject-burst
"""

import argparse
import glob
import json
import os
import random
import time

import numpy as np
import pandas as pd
from kafka import KafkaProducer

DATA_DIR = "data"
TOPIC = "network-traffic"
KAFKA_BOOTSTRAP = "localhost:9093"  # remapped port, see docker-compose.yml


def load_traffic(limit: int) -> pd.DataFrame:
    csv_files = glob.glob(os.path.join(DATA_DIR, "**", "*.csv"), recursive=True)
    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found under {DATA_DIR}/. Download the dataset first:\n"
            f"  kaggle datasets download -d cicdataset/cicids2017 -p data/ --unzip"
        )

    frames = [pd.read_csv(p, low_memory=False) for p in csv_files]
    full = pd.concat(frames, ignore_index=True)
    full.columns = [c.strip() for c in full.columns]

    if limit and len(full) > limit:
        full = full.sample(n=limit, random_state=1).reset_index(drop=True)

    return full


def row_to_message(row: pd.Series) -> dict:
    """Converts a pandas row to a JSON-serializable dict, replacing
    NaN/inf (common in CICIDS2017's ratio-based flow features) with None."""
    record = row.to_dict()
    clean = {}
    for k, v in record.items():
        if isinstance(v, float) and (np.isnan(v) or np.isinf(v)):
            clean[k] = None
        elif isinstance(v, (np.integer,)):
            clean[k] = int(v)
        elif isinstance(v, (np.floating,)):
            clean[k] = float(v)
        else:
            clean[k] = v
    return clean


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=5000,
                         help="number of flow records to stream")
    parser.add_argument("--inject-burst", action="store_true",
                         help="after ~30%% of the stream, send a rapid burst of "
                              "attack-labeled traffic to simulate an incident")
    parser.add_argument("--min-delay", type=float, default=0.02)
    parser.add_argument("--max-delay", type=float, default=0.2)
    args = parser.parse_args()

    print("Loading traffic data...")
    df = load_traffic(args.limit)
    print(f"Loaded {len(df)} records.")

    producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
    )

    normal_rows = df[df["Label"].astype(str).str.strip() == "BENIGN"]
    attack_rows = df[df["Label"].astype(str).str.strip() != "BENIGN"]
    print(f"{len(normal_rows)} benign rows, {len(attack_rows)} attack rows available.")

    burst_point = int(len(df) * 0.3) if args.inject_burst else None

    sent = 0
    for i, (_, row) in enumerate(df.iterrows()):
        message = row_to_message(row)
        message["true_label"] = message.pop("Label", "UNKNOWN")
        producer.send(TOPIC, value=message)
        sent += 1

        delay = random.uniform(args.min_delay, args.max_delay)
        time.sleep(delay)

        if args.inject_burst and i == burst_point and len(attack_rows) > 0:
            print(f"\n>>> Injecting attack burst at message {i} <<<\n")
            burst_size = min(200, len(attack_rows))
            burst_sample = attack_rows.sample(n=burst_size, random_state=random.randint(0, 9999))
            for _, burst_row in burst_sample.iterrows():
                burst_message = row_to_message(burst_row)
                burst_message["true_label"] = burst_message.pop("Label", "UNKNOWN")
                producer.send(TOPIC, value=burst_message)
                sent += 1
                time.sleep(0.005)  # rapid-fire, no realistic jitter — this IS the attack
            print(">>> Burst complete, resuming normal traffic <<<\n")

        if sent % 200 == 0:
            print(f"Sent {sent} messages...")

    producer.flush()
    print(f"\nDone. Sent {sent} total messages to topic '{TOPIC}'.")


if __name__ == "__main__":
    main()
