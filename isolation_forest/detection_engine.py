# detection_engine.py

import os
from datetime import datetime
from typing import Optional

import pandas as pd
from sklearn.ensemble import IsolationForest

# List of network attributes monitored by the algorithm
FEATURES = [
    "file_write_rate",
    "file_rename_count",
    "process_count",
    "failed_login_count",
    "outbound_conn_count",
    "smb_conn_count",
]

# Threshold limits for medium and high risk activity levels
RANGES = {
    "file_write_rate": [45, 70],
    "file_rename_count": [6, 15],
    "process_count": [41, 55],
    "failed_login_count": [4, 8],
    "outbound_conn_count": [20, 30],
    "smb_conn_count": [16, 25],

}


# Convert zero-based array index to standard row number
def to_display_row(idx: int) -> int:
    return idx + 1


# Format list of anomaly indices for the text report
def format_row_list(indices: list[int], limit: int = 15) -> str:
    rows = [str(to_display_row(i)) for i in indices[:limit]]
    if not rows:
        return "None"
    suffix = "..." if len(indices) > limit else ""
    return f"{', '.join(rows)}{suffix}"


# Load baseline data and train the Isolation Forest model
def load_model() -> Optional[IsolationForest]:
    try:
        # Read training data from the shared data folder at the project root (one level up from this script)
        train_df = pd.read_csv("../data/normal_traffic.csv")
    except FileNotFoundError:
        print("Error: ../data/normal_traffic.csv not found. Run normal_scenario.py first.")
        return None

    model = IsolationForest(contamination=0.05, random_state=42)
    model.fit(train_df[FEATURES])
    return model


# Standardise text labels for consistent metric calculation
def normalise_label(value: object) -> str:
    text = str(value).strip().lower()

    if text in {"0", "normal", "benign", "baseline"}:
        return "normal"
    if text in {"1", "early_warning", "early warning", "warning", "medium"} or "early" in text:
        return "early_warning"
    if text in {"2", "active_attack", "active attack", "attack", "critical", "high"} or "ransom" in text:
        return "active_attack"

    return text


# Extract the label column from the dataset
def get_label_series(df: pd.DataFrame) -> Optional[pd.Series]:
    if "label" not in df.columns:
        return None
    return df["label"].apply(normalise_label)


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


# Find the first instance where a detected anomaly matches a true label
def first_index_where(indices: list[int], allowed_indices: set[int]) -> Optional[int]:
    for idx in indices:
        if idx in allowed_indices:
            return idx
    return None


# Calculate evaluation metrics based on predictions vs true labels
def build_metrics(indices: list[int], labels: Optional[pd.Series], total_rows: int) -> list[str]:
    if labels is None:
        return [
            "Precision: N/A",
            "Recall: N/A",
            "False Positive Rate: N/A",
            "Time-to-Detection Delay: N/A",
            "Reason: label column not found.",
        ]

    predicted_abnormal = set(indices)
    true_abnormal = {i for i, label in enumerate(labels) if label != "normal"}
    true_normal = set(range(total_rows)) - true_abnormal

    tp = len(predicted_abnormal & true_abnormal)
    fp = len(predicted_abnormal & true_normal)
    fn = len(true_abnormal - predicted_abnormal)
    tn = len(true_normal - predicted_abnormal)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0

    first_true_abnormal = min(true_abnormal) if true_abnormal else None
    first_detected_abnormal = first_index_where(indices, true_abnormal)

    if first_true_abnormal is not None and first_detected_abnormal is not None:
        detection_delay = first_detected_abnormal - first_true_abnormal
        detection_delay_text = f"{detection_delay} row(s)"
    else:
        detection_delay_text = "N/A"

    lines = [
        f"Precision: {precision:.3f}",
        f"Recall: {recall:.3f}",
        f"False Positive Rate: {false_positive_rate:.3f}",
        f"Time-to-Detection Delay: {detection_delay_text}",
    ]

    if first_true_abnormal is not None:
        lines.append(f"First True Abnormal Row: {to_display_row(first_true_abnormal)}")
    if first_detected_abnormal is not None:
        lines.append(f"First Detected Abnormal Row: {to_display_row(first_detected_abnormal)}")

    return lines


# Execute the detection algorithm on the selected dataset scenario
def run_specific_test(filename: str) -> None:
    # Initialise model and verify dataset file exists
    model_if = load_model()
    if model_if is None:
        return

    # Build the full input path by pointing to the shared data folder one level up
    path = f"../data/{filename}"
    if not os.path.exists(path):
        print(f"Error: {path} not found.")
        return

    # Process data and generate anomaly predictions
    df_test = pd.read_csv(path)
    preds = model_if.predict(df_test[FEATURES])
    indices = [i for i, pred in enumerate(preds) if pred == -1]

    anomaly_rate = len(indices) / len(preds)
    labels = get_label_series(df_test)

    # Gather evidence for flagged rows
    all_evidence: list[tuple[int, list[str], str]] = []
    for idx in indices:
        row_data = df_test.iloc[idx]
        breaches, severity = classify_row_severity(row_data)
        if breaches:
            all_evidence.append((idx, breaches, severity))

    evidence_by_index = {idx: (breaches, severity) for idx, breaches, severity in all_evidence}
    medium_or_high_indices = [idx for idx, _, sev in all_evidence if sev in {"MEDIUM", "HIGH"}]
    high_indices = [idx for idx, _, sev in all_evidence if sev == "HIGH"]

    # --- DYNAMIC SYSTEM STATUS RULES ---
    evidence_lines: list[str] = []

    # Rule 1: CRITICAL (High risk breaches found OR anomaly rate is huge)
    if high_indices or anomaly_rate >= 0.15:
        status = "SYSTEM STATUS: CRITICAL - RANSOMWARE DETECTED"
        action = "EMERGENCY: Automated system lockdown initiated."
        if indices:
            evidence_lines.append(f"Abnormal behaviour was first detected at Row {to_display_row(indices[0])}.")

        if high_indices:
            first_high = high_indices[0]
            breaches, _ = evidence_by_index[first_high]
            evidence_lines.append(
                f"\nCritical breach evidence at Row {to_display_row(first_high)}:\n" + "\n".join(breaches))

    # Rule 2: ALERT (Medium risk breaches found OR anomaly rate is elevated)
    elif medium_or_high_indices or anomaly_rate > 0.055:
        status = "SYSTEM STATUS: ALERT - UNUSUAL ACTIVITY"
        action = "CAUTION: Flagged for manual forensic review."
        if indices:
            evidence_lines.append(
                f"The system first detected suspicious behaviour at Row {to_display_row(indices[0])}.")

        sample_rows = medium_or_high_indices[:3]
        if sample_rows:
            for idx in sample_rows:
                breaches, _ = evidence_by_index[idx]
                evidence_lines.append(f"\nSuspicious behaviour at Row {to_display_row(idx)}:\n" + "\n".join(breaches))

    # Rule 3: NORMAL
    else:
        status = "SYSTEM STATUS: NORMAL"
        action = "No intervention required. Monitoring continues."
        evidence_lines.append("No significant ransomware-like threshold breaches detected.")
        if indices:
            evidence_lines.append(f"Low-level model anomalies observed as baseline noise: {len(indices)} point(s).")
    # -----------------------------------

    # Compile the final text report
    output = [
        f"--- ANALYSIS REPORT: {filename} ---",
        status,
        f"Action: {action}",
        "-" * 30,
        "--- PRIMARY EVIDENCE ---",
        "\n".join(evidence_lines),
        "-" * 30,
        "--- DETECTION LOG ---",
        f"Incident Timeline (Row IDs): {format_row_list(indices)}",
        f"Total Points of Interest: {len(indices)} ({anomaly_rate * 100:.1f}% Anomaly Rate)",
        "-" * 30,
        "--- EVALUATION ---",
        *build_metrics(indices, labels, len(df_test)),
        "-" * 30,
        "--- AUDIT METADATA ---",
        f"Timestamp: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
        "Detection Mode: Isolation Forest (Dynamic Ruleset)",
        f"Data Scope: {len(preds)} Rows Analysed",
    ]

    print("\n" + "\n".join(output) + "\n" + "=" * 30)

    # Save text report to the results folder inside isolation_forest
    os.makedirs("results", exist_ok=True)
    result_path = f"results/{filename.replace('.csv', '_results.txt')}"
    with open(result_path, "w", encoding="utf-8") as file:
        file.write("\n".join(output))

    # Export row-by-row prediction timeline for dynamic graph generation
    timeline_df = df_test.copy()
    timeline_df['Prediction'] = preds
    csv_path = f"results/{filename.replace('.csv', '_timeline.csv')}"
    timeline_df.to_csv(csv_path, index=False)


# Main execution block
if __name__ == "__main__":
    print("--- Ransomware Early Detection Prototype ---")
    print("1: normal_traffic.csv | 2: early_warning.csv | 3: active_attack.csv")
    choice = input("\nSelect a dataset to analyse (1-3): ").strip()

    files = {
        "1": "normal_traffic.csv",
        "2": "early_warning.csv",
        "3": "active_attack.csv",
    }

    if choice in files:
        run_specific_test(files[choice])
    else:
        print("Invalid selection.")