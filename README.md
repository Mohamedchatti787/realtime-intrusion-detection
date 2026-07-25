# Real-Time Network Intrusion Detection

A live, always-on pipeline: simulated network traffic streams through
Kafka-compatible Redpanda, gets classified in real time (benign vs.
attack type — DDoS, PortScan, BruteForce, Botnet, Web Attack,
Infiltration), stored in PostgreSQL, and shown on a live-updating
SOC-style Streamlit dashboard.

This is a data-engineering project first and an ML project second — the
model is a fairly standard multi-class classifier; the point is the
**system**: multiple services running concurrently, streaming data
end-to-end, a dashboard that reacts to live events instead of a static
snapshot.

## Architecture

```
CICIDS2017 traffic records (replayed as a live stream, with an optional
attack-burst injection to simulate a real incident)
        │
        ▼
   producer/stream_traffic.py  ──────────►  Redpanda (Kafka-compatible)
                                                       │
                                                       ▼
                                       consumer/classify_and_store.py
                                       (loads the trained model, scores
                                        each connection, writes to Postgres)
                                                       │
                             ┌─────────────────────────┴─────────────────────────┐
                             ▼                                                   ▼
                       PostgreSQL                                    dashboard/app.py (Streamlit)
                  (every scored connection,                    live connection feed, attack-type
                   queryable for later analysis)                breakdown, rolling threat-level
                                                                  chart, top attacking source IPs,
                                                                  alert panel on attack spikes
```

## Why Redpanda instead of Kafka

Redpanda speaks the same Kafka protocol (so all the Python client code
is identical to what you'd write for real Kafka) but runs as a single
lightweight Docker container instead of needing Kafka + Zookeeper +
JVM overhead — much friendlier for running this on a laptop.

## Dataset

[CICIDS2017](https://www.kaggle.com/datasets/cicdataset/cicids2017)
(Canadian Institute for Cybersecurity) — labeled network flow records
covering benign traffic and multiple real attack types: DDoS, PortScan,
Brute Force (FTP/SSH), Botnet, Web Attacks, Infiltration.

```bash
kaggle datasets download -d cicdataset/cicids2017 -p data/ --unzip
```

## Project structure

```
realtime-intrusion-detection/
├── data/                        # downloaded CICIDS2017 CSVs go here
├── model/
│   ├── train.py                 # trains the multi-class traffic classifier
│   └── ids_model.pkl             # saved model + label encoder (after training)
├── producer/
│   └── stream_traffic.py         # replays traffic as a live stream, can inject attack bursts
├── consumer/
│   └── classify_and_store.py     # consumes stream, classifies, writes to Postgres
├── dashboard/
│   └── app.py                     # live SOC-style Streamlit dashboard
├── docker-compose.yml              # Redpanda + Postgres (infra only)
├── requirements.txt
└── README.md
```

## Quickstart

### 1. Start the infrastructure (Redpanda + Postgres)

```bash
docker compose up -d
```

This starts Redpanda (Kafka-compatible broker) and Postgres in the
background. Everything else (training, producer, consumer, dashboard)
runs directly with Python — easier to see output and debug than
containerizing every piece.

### 2. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 3. Train the classifier (one-time, offline)

```bash
python model/train.py --limit 50000
```

Trains an XGBoost multi-class classifier on a subset of CICIDS2017,
saves it to `model/ids_model.pkl`, and prints a classification report
(precision/recall/F1 per attack type).

### 4. Start the consumer (run this first — it needs to be listening
   before the producer sends anything)

```bash
python consumer/classify_and_store.py
```

### 5. Start the producer, in a separate terminal

```bash
python producer/stream_traffic.py --limit 5000
```

Add `--inject-burst` to simulate a DDoS attack partway through the
stream — good for demoing the dashboard reacting live to an incident:

```bash
python producer/stream_traffic.py --limit 5000 --inject-burst
```

### 6. Launch the dashboard, in a third terminal

```bash
streamlit run dashboard/app.py
```

## Results

| Metric | Score |
|---|---|
| Overall accuracy | 100% (on a 50k-row subset) |
| Macro F1 (across attack types) | 0.86 |
| DDoS recall | 1.00 |
| PortScan recall | 0.99 |
| Web Attack (Brute Force/XSS) recall | 0.25-0.33 (too few training examples in this subset) |

*Trained on a 50,000-row stratified sample from CICIDS2017 (Monday-Friday 
traffic). Rare attack classes (Web Attacks, Bot) have very few examples 
in this subset and underperform accordingly — full-dataset training 
(2.8M rows) would give these classes enough signal to learn from, and 
is a documented next step.*

## Suggested next steps once the base version works

- Add a second consumer group doing simple anomaly detection (e.g.
  connection rate per source IP) alongside the supervised classifier,
  so the system also catches attack patterns not in the training labels
- Add alerting: a Slack/email webhook fired when attack rate crosses a
  threshold in a rolling window
- Swap the offline-trained model for online/incremental learning
  (River library) so the model itself adapts as traffic patterns shift
- Deploy the whole stack to a small cloud VM so the dashboard has a
  public URL instead of only running on localhost
