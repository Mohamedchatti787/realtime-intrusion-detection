"""
Consumes network traffic messages from the Redpanda/Kafka topic,
classifies each one with the model trained by model/train.py, and
writes the result to PostgreSQL for the dashboard to read.

Run this BEFORE starting the producer, so no messages are missed.

Usage:
    python consumer/classify_and_store.py
"""

import json
import os
import time

import joblib
import numpy as np
import pandas as pd
import psycopg2
from kafka import KafkaConsumer

TOPIC = "network-traffic"
KAFKA_BOOTSTRAP = "localhost:9093"  # remapped port, see docker-compose.yml
MODEL_PATH = "model/ids_model.pkl"

PG_CONFIG = dict(
    host="localhost",
    port=5433,  # remapped port, see docker-compose.yml
    dbname="ids_db",
    user="ids_user",
    password="ids_password",
)

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS classified_traffic (
    id SERIAL PRIMARY KEY,
    received_at TIMESTAMP DEFAULT NOW(),
    source_ip TEXT,
    destination_ip TEXT,
    destination_port TEXT,
    protocol TEXT,
    predicted_label TEXT,
    predicted_confidence REAL,
    true_label TEXT,
    is_attack BOOLEAN
);
"""

INSERT_SQL = """
INSERT INTO classified_traffic
    (source_ip, destination_ip, destination_port, protocol,
     predicted_label, predicted_confidence, true_label, is_attack)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
"""


def connect_pg_with_retry(retries: int = 10, delay: float = 3.0):
    for attempt in range(retries):
        try:
            conn = psycopg2.connect(**PG_CONFIG)
            conn.autocommit = True
            return conn
        except psycopg2.OperationalError as e:
            print(f"Postgres not ready yet (attempt {attempt+1}/{retries}): {e}")
            time.sleep(delay)
    raise RuntimeError("Could not connect to Postgres after retries. Is `docker compose up -d` running?")


def preprocess_message(message: dict, feature_cols: list) -> pd.DataFrame:
    """Aligns an incoming message to the exact feature columns the model
    was trained on, filling anything missing with 0 (same fallback the
    training script uses for degenerate columns)."""
    row = {col: message.get(col, 0) for col in feature_cols}
    df = pd.DataFrame([row])
    df = df.apply(pd.to_numeric, errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan).fillna(0)
    return df


def main():
    print(f"Loading model from {MODEL_PATH}...")
    bundle = joblib.load(MODEL_PATH)
    model = bundle["model"]
    encoder = bundle["label_encoder"]
    feature_cols = bundle["feature_cols"]

    print("Connecting to Postgres...")
    conn = connect_pg_with_retry()
    cur = conn.cursor()
    cur.execute(CREATE_TABLE_SQL)
    print("Table ready.")

    print(f"Connecting to Kafka topic '{TOPIC}'...")
    consumer = KafkaConsumer(
        TOPIC,
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        auto_offset_reset="latest",
        enable_auto_commit=True,
    )
    print("Listening for traffic... (start the producer now, in another terminal)")

    for message in consumer:
        data = message.value
        true_label = data.get("true_label", "UNKNOWN")

        X = preprocess_message(data, feature_cols)
        pred_idx = model.predict(X)[0]
        pred_proba = model.predict_proba(X)[0]
        predicted_label = encoder.inverse_transform([pred_idx])[0]
        confidence = float(pred_proba[pred_idx])
        is_attack = predicted_label != "BENIGN"

        cur.execute(INSERT_SQL, (
            data.get("Source IP", "unknown"),
            data.get("Destination IP", "unknown"),
            str(data.get("Destination Port", "unknown")),
            str(data.get("Protocol", "unknown")),
            predicted_label,
            confidence,
            true_label,
            is_attack,
        ))

        flag = "🚨 ATTACK" if is_attack else "  benign "
        print(f"{flag} | predicted={predicted_label:15s} true={true_label:15s} "
              f"conf={confidence:.2f}")


if __name__ == "__main__":
    main()
