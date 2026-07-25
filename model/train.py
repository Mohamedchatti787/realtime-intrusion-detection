"""
Trains a multi-class classifier on CICIDS2017 network flow records:
benign vs. DDoS, PortScan, Brute Force, Botnet, Web Attack, Infiltration.

CICIDS2017 ships as several CSVs (one per day/attack scenario). This
script loads all CSVs found under data/, concatenates them, cleans up
CICIDS2017's notoriously messy column names and values (leading spaces
in headers, inf/nan from divide-by-zero flow features), samples a
subset for fast iteration, trains an XGBoost classifier, and saves it
alongside the label encoder and the feature column list so the consumer
can reuse the exact same preprocessing.

Usage:
    python model/train.py --limit 50000
"""

import argparse
import glob
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

DATA_DIR = "data"
MODEL_PATH = "model/ids_model.pkl"


def load_all_csvs(limit: int) -> pd.DataFrame:
    csv_files = glob.glob(os.path.join(DATA_DIR, "**", "*.csv"), recursive=True)
    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found under {DATA_DIR}/. Download the dataset first:\n"
            f"  kaggle datasets download -d cicdataset/cicids2017 -p data/ --unzip"
        )

    print(f"Found {len(csv_files)} CSV files. Loading...")
    frames = []
    for path in csv_files:
        try:
            df = pd.read_csv(path, low_memory=False)
            frames.append(df)
        except Exception as e:
            print(f"  skipping {path}: {e}")

    full = pd.concat(frames, ignore_index=True)
    print(f"Loaded {len(full)} total rows before sampling.")

    # CICIDS2017 columns often have leading/trailing whitespace
    full.columns = [c.strip() for c in full.columns]

    if "Label" not in full.columns:
        raise RuntimeError(
            f"Expected a 'Label' column after stripping whitespace, but got: "
            f"{list(full.columns)[:10]}... Check the CSV format hasn't changed."
        )

    if limit and len(full) > limit:
        full = full.sample(n=limit, random_state=42).reset_index(drop=True)

    print(f"Using {len(full)} rows after sampling.")
    return full


def clean_and_split(df: pd.DataFrame):
    # keep only numeric feature columns, drop the label for X
    feature_cols = [c for c in df.columns if c != "Label"]
    X = df[feature_cols].apply(pd.to_numeric, errors="coerce")

    # CICIDS2017 flow features can be +/- inf from divide-by-zero ratios
    X = X.replace([np.inf, -np.inf], np.nan)
    X = X.fillna(X.median(numeric_only=True))
    X = X.fillna(0)  # any column that was all-NaN

    y_raw = df["Label"].astype(str).str.strip()

    return X, y_raw, feature_cols


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=50000,
                         help="max rows to sample across all CSVs (for fast training)")
    parser.add_argument("--n_estimators", type=int, default=200)
    args = parser.parse_args()

    df = load_all_csvs(args.limit)
    X, y_raw, feature_cols = clean_and_split(df)

    print("\nClass distribution:")
    print(y_raw.value_counts())

    encoder = LabelEncoder()
    y = encoder.fit_transform(y_raw)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"\nTraining XGBoost on {len(X_train)} rows, {len(feature_cols)} features, "
          f"{len(encoder.classes_)} classes...")

    model = XGBClassifier(
        n_estimators=args.n_estimators,
        max_depth=8,
        learning_rate=0.1,
        objective="multi:softprob",
        num_class=len(encoder.classes_),
        eval_metric="mlogloss",
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    print("\n=== Classification Report ===")
    print(classification_report(y_test, y_pred, target_names=encoder.classes_))

    os.makedirs("model", exist_ok=True)
    joblib.dump({
        "model": model,
        "label_encoder": encoder,
        "feature_cols": feature_cols,
    }, MODEL_PATH)
    print(f"\nSaved model + label encoder + feature list to {MODEL_PATH}")


if __name__ == "__main__":
    main()
