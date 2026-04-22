import pandas as pd
import numpy as np
import os
from datetime import datetime
from sklearn.covariance import EllipticEnvelope

# Features used for anomaly detection
FEATURES = ["file_write_rate", "file_rename_count", "process_count",
            "failed_login_count", "outbound_conn_count", "smb_conn_count"]

# Threshold limits for medium and high risk activity levels
RANGES = {
    "file_write_rate": [45, 70],
    "file_rename_count": [6, 15],
    "process_count": [41, 55],
    "failed_login_count": [4, 8],
    "outbound_conn_count": [20, 30],
    "smb_conn_count": [16, 25],
}


# Format list of anomaly indices for the text report
def format_row_list(indices: list[int], limit: int = 15) -> str:
    rows = [str(i + 1) for i in indices[:limit]]
    if not rows:
        return "None"
    suffix = "..." if len(indices) > limit else ""
    return f"{', '.join(rows)}{suffix}"


# Standardise label text for metric calculation
def normalise_label(value: object) -> str:
    text = str(value).strip().lower()
    if text in {"0", "normal", "benign", "baseline"}:
        return "normal"
    return "abnormal"


# Evaluate row data against risk thresholds to determine severity
def classify_row_severity(row_data: pd.Series) -> tuple[list[str], str]:
    breaches: list[str] = []
    severity = "LOW"

    for feature in FEATURES:
        if row_data[feature] >= RANGES[feature][0]:
            level = "HIGH" if row_data[feature] >= RANGES[feature][1] else "MEDIUM"
            label_name = feature.replace("_", " ").title().replace("Login", "Logon")
            breaches.append(f"-> {label_name}: {row_data[feature]} ({level} RISK)")

            if level == "HIGH":
                severity = "HIGH"
            elif level == "MEDIUM" and severity != "HIGH":
                severity = "MEDIUM"

    return breaches, severity


# Calculate precision, recall and false positive rate
def calculate_metrics(indices: list[int], df: pd.DataFrame) -> list[str]:
    if "label" not in df.columns:
        return ["Precision: N/A", "Recall: N/A", "False Positive Rate: N/A",
                "Time-to-Detection Delay: N/A"]

    total_rows = len(df)
    labels = df["label"].apply(normalise_label)

    predicted_set = set(indices)
    true_abnormal_set = {i for i, label in enumerate(labels) if label != "normal"}
    true_normal_set = set(range(total_rows)) - true_abnormal_set

    tp = len(predicted_set & true_abnormal_set)
    fp = len(predicted_set & true_normal_set)
    fn = len(true_abnormal_set - predicted_set)
    tn = len(true_normal_set - predicted_set)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    # Calculate Time-to-Detection
    first_true_abnormal = min(true_abnormal_set) if true_abnormal_set else None
    first_detected_abnormal = None
    for idx in indices:
        if idx in true_abnormal_set:
            first_detected_abnormal = idx
            break

    if first_true_abnormal is not None and first_detected_abnormal is not None:
        detection_delay = first_detected_abnormal - first_true_abnormal
        detection_delay_text = f"{detection_delay} row(s)"
    else:
        detection_delay_text = "N/A"

    lines = [
        f"Precision: {precision:.3f}",
        f"Recall: {recall:.3f}",
        f"False Positive Rate: {fpr:.3f}",
        f"Time-to-Detection Delay: {detection_delay_text}",
    ]

    if first_true_abnormal is not None:
        lines.append(f"First True Abnormal Row: {first_true_abnormal + 1}")
    if first_detected_abnormal is not None:
        lines.append(f"First Detected Abnormal Row: {first_detected_abnormal + 1}")

    return lines


def run_baseline_test(filename: str) -> None:
    # Load training data from the shared data folder at the project root (one level up from this script)
    try:
        train_df = pd.read_csv("../data/normal_traffic.csv")
    except FileNotFoundError:
        print("Error: ../data/normal_traffic.csv missing.")
        return

    # Initialise model with 5% contamination factor
    model = EllipticEnvelope(contamination=0.05, random_state=42)
    model.fit(train_df[FEATURES])

    # Build the full input path by pointing to the shared data folder one level up
    path = f"../data/{filename}"
    if not os.path.exists(path):
        print(f"Error: {path} not found.")
        return

    # Process test file and generate predictions
    test_df = pd.read_csv(path)
    preds = model.predict(test_df[FEATURES])

    # Identify anomaly indices and rates
    indices = [i for i, pred in enumerate(preds) if pred == -1]
    anomaly_rate = len(indices) / len(test_df)

    # Gather evidence for flagged rows
    all_evidence: list[tuple[int, list[str], str]] = []
    for idx in indices:
        row_data = test_df.iloc[idx]
        breaches, severity = classify_row_severity(row_data)
        if breaches:
            all_evidence.append((idx, breaches, severity))

    evidence_by_index = {idx: (breaches, severity) for idx, breaches, severity in all_evidence}
    high_indices = [idx for idx, _, sev in all_evidence if sev == "HIGH"]
    medium_or_high_indices = [idx for idx, _, sev in all_evidence if sev in {"MEDIUM", "HIGH"}]

    # --- DYNAMIC SYSTEM STATUS RULES ---
    evidence_lines: list[str] = []

    if high_indices or anomaly_rate >= 0.15:
        status = "SYSTEM STATUS: CRITICAL - RANSOMWARE DETECTED"
        action = "EMERGENCY: Automated system lockdown initiated."
        if indices:
            evidence_lines.append(f"Abnormal behaviour was first detected at Row {indices[0] + 1}.")
        if high_indices:
            first_high = high_indices[0]
            breaches, _ = evidence_by_index[first_high]
            evidence_lines.append(
                f"\nCritical breach evidence at Row {first_high + 1}:\n" + "\n".join(breaches))

    elif medium_or_high_indices or anomaly_rate > 0.051:
        status = "SYSTEM STATUS: ALERT - UNUSUAL ACTIVITY"
        action = "CAUTION: Flagged for manual forensic review."
        if indices:
            evidence_lines.append(
                f"The system first detected suspicious behaviour at Row {indices[0] + 1}.")
        sample_rows = medium_or_high_indices[:3]
        if sample_rows:
            for idx in sample_rows:
                breaches, _ = evidence_by_index[idx]
                evidence_lines.append(
                    f"\nSuspicious behaviour at Row {idx + 1}:\n" + "\n".join(breaches))

    else:
        status = "SYSTEM STATUS: NORMAL"
        action = "No intervention required. Monitoring continues."
        evidence_lines.append("No significant ransomware-like threshold breaches detected.")
        if indices:
            evidence_lines.append(
                f"Low-level model anomalies observed as baseline noise: {len(indices)} point(s).")

    metrics_lines = calculate_metrics(indices, test_df)
    timeline_str = format_row_list(indices)

    # Format report output
    output = [
        f"--- ANALYSIS REPORT: {filename} ---",
        status,
        f"Action: {action}",
        f"Algorithm: Elliptic Envelope (Statistical)",
        "-" * 30,
        "--- PRIMARY EVIDENCE ---",
        "\n".join(evidence_lines),
        "-" * 30,
        "--- DETECTION LOG ---",
        f"Incident Timeline (Row IDs): {timeline_str}",
        f"Total Points of Interest: {len(indices)} ({anomaly_rate * 100:.1f}% Anomaly Rate)",
        "-" * 30,
        "--- EVALUATION ---",
        *metrics_lines,
        "-" * 30,
        "--- AUDIT METADATA ---",
        f"Timestamp: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
        "Detection Mode: Elliptic Envelope (Statistical Baseline)",
        f"Data Scope: {len(test_df)} Rows Analysed"
    ]

    print("\n" + "\n".join(output) + "\n" + "=" * 30)

    # Ensure the results folder exists
    os.makedirs("results", exist_ok=True)

    # Save results to text file
    log_path = f"results/{filename.replace('.csv', '_baseline.txt')}"
    with open(log_path, "w", encoding="utf-8") as f:
        f.write("\n".join(output))

    # Export row-by-row prediction timeline for Jupyter notebook graphs
    timeline_df = test_df.copy()
    timeline_df['Prediction'] = preds
    csv_path = f"results/{filename.replace('.csv', '_timeline.csv')}"
    timeline_df.to_csv(csv_path, index=False)


if __name__ == "__main__":
    # Terminal interface for scenario selection
    print("--- Baseline Detection Prototype ---")
    print("1: normal_traffic.csv | 2: early_warning.csv | 3: active_attack.csv")
    choice = input("\nSelect dataset to analyse (1-3): ").strip()

    files = {"1": "normal_traffic.csv", "2": "early_warning.csv", "3": "active_attack.csv"}
    if choice in files:
        run_baseline_test(files[choice])
    else:
        print("Invalid selection.")