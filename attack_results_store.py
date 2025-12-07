# attack_results_store.py
import os
import pandas as pd
from datetime import datetime

DEFAULT_COLUMNS = [
    "run_id", "run_timestamp", "attack_type",
    "precision", "recall", "f1_score", "accuracy",
    "avg_detection_time", "true_positives", "true_negatives",
    "false_positives", "false_negatives"
]

# map known dataset names to canonical attack types
_ATTACK_NAME_KEYWORDS = {
    "resource": ["resource", "resource consumption"],
    "bandwidth": ["bandwidth", "bandwidth consumption"]
}

def _match_attack_type(name):
    if not isinstance(name, str):
        return None
    lname = name.lower()
    for canon, keywords in _ATTACK_NAME_KEYWORDS.items():
        for kw in keywords:
            if kw in lname:
                return canon
    return None

def _row_from_metrics(run_id, run_ts, attack_type, metrics):
    return {
        "run_id": run_id,
        "run_timestamp": run_ts,
        "attack_type": attack_type,
        "precision": metrics.get("precision", float("nan")),
        "recall": metrics.get("recall", float("nan")),
        "f1_score": metrics.get("f1_score", float("nan")),
        "accuracy": metrics.get("accuracy", float("nan")),
        "avg_detection_time": metrics.get("avg_detection_time", float("nan")),
        "true_positives": metrics.get("true_positives", float("nan")),
        "true_negatives": metrics.get("true_negatives", float("nan")),
        "false_positives": metrics.get("false_positives", float("nan")),
        "false_negatives": metrics.get("false_negatives", float("nan"))
    }

def store_and_aggregate_results(results_dict, storage_path="attack_results_history.csv", keep_last_n=None, verbose=True):
    """
    Append resource/bandwidth run metrics from results_dict to CSV and return aggregated means.
    - results_dict: mapping dataset_name -> metrics (the same `results` in your main)
    - storage_path: file to persist history
    - keep_last_n: if int, keep only last N runs per attack_type (helpful for rolling averages)
    """
    # ensure file exists with header
    if not os.path.exists(storage_path):
        pd.DataFrame(columns=DEFAULT_COLUMNS).to_csv(storage_path, index=False)

    history = pd.read_csv(storage_path)

    run_id = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    run_ts = datetime.utcnow().isoformat()
    rows = []
    for dataset_name, metrics in results_dict.items():
        attack_type = _match_attack_type(dataset_name)
        if attack_type in ("resource", "bandwidth"):
            rows.append(_row_from_metrics(run_id, run_ts, attack_type, metrics))

    if rows:
        new_df = pd.DataFrame(rows, columns=DEFAULT_COLUMNS)
        history = pd.concat([history, new_df], ignore_index=True)

        # optionally keep only last N runs per attack
        if keep_last_n is not None and isinstance(keep_last_n, int) and keep_last_n > 0:
            trimmed = []
            for attack in history['attack_type'].unique():
                sub = history[history['attack_type'] == attack].copy()
                sub = sub.sort_values("run_timestamp").tail(keep_last_n)
                trimmed.append(sub)
            if trimmed:
                history = pd.concat(trimmed, ignore_index=True)

        # save updated history
        history.to_csv(storage_path, index=False)
        if verbose:
            print(f"Appended {len(rows)} row(s) to {storage_path}")
    else:
        if verbose:
            print("No resource/bandwidth entries found in results_dict; nothing appended.")

    # Convert numeric columns and aggregate
    if history.empty:
        if verbose:
            print("History empty; nothing to aggregate.")
        return pd.DataFrame()

    numeric_cols = ["precision", "recall", "f1_score", "accuracy", "avg_detection_time",
                    "true_positives", "true_negatives", "false_positives", "false_negatives"]
    for c in numeric_cols:
        history[c] = pd.to_numeric(history[c], errors="coerce")

    agg = history.groupby("attack_type")[numeric_cols].agg(["mean", "count"])
    agg.columns = [f"{col[0]}_{col[1]}" for col in agg.columns]
    agg = agg.reset_index()

    if verbose:
        print("\n=== Aggregated attack metrics (across stored runs) ===")
        for _, row in agg.iterrows():
            attack = row['attack_type']
            # remove recall and runs from output
            print(
                f"- {attack.upper():10s} "
                f"| precision: {row.get('precision_mean', float('nan')):.4f} "
                f"| f1: {row.get('f1_score_mean', float('nan')):.4f} "
                f"| accuracy: {row.get('accuracy_mean', float('nan')):.4f} "
                f"| avg_time: {row.get('avg_detection_time_mean', float('nan')):.4f}s"
            )


    return agg
