#!/usr/bin/env python3

import json
import numpy as np
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from collections import defaultdict
import argparse
from datetime import datetime
from pathlib import Path
import warnings
warnings.filterwarnings('ignore')


def classify_risk_level(risk_score):
    if risk_score >= 1.50:
        return "CRITICAL"
    if risk_score >= 1.00:
        return "HIGH"
    if risk_score >= 0.30:
        return "MEDIUM"
    return "LOW"


def severity_distribution(composite_scores):
    distribution = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for score_data in composite_scores.values():
        level = classify_risk_level(score_data['composite_risk'])
        distribution[level] += 1
    return distribution


def text_report(output_path, timeline, threshold, composite_scores,
                               sorted_templates, template_info):
    severity = severity_distribution(composite_scores)
    top_n = min(10, len(sorted_templates))

    with open(output_path, 'w') as f:
        f.write("=" * 100 + "\n")
        f.write("ISOLATION FOREST ANOMALY DETECTION REPORT (v2)\n")
        f.write("=" * 100 + "\n")
        f.write(f"Generated At      : {datetime.now().isoformat()}\n")
        f.write(f"Total Events      : {len(timeline):,}\n")
        f.write(f"Anomaly Threshold : {threshold:.4f}\n")
        f.write(f"Anomalies Detected: {len(composite_scores):,}\n")
        f.write(f"Unique Templates  : {len(sorted_templates):,}\n")
        f.write("\n")

        f.write("Severity Distribution\n")
        f.write("-" * 100 + "\n")
        f.write(f"CRITICAL (>= 1.50): {severity['CRITICAL']:,}\n")
        f.write(f"HIGH     (>= 1.00): {severity['HIGH']:,}\n")
        f.write(f"MEDIUM   (>= 0.30): {severity['MEDIUM']:,}\n")
        f.write(f"LOW      (<  0.30): {severity['LOW']:,}\n")
        f.write("\n")

        f.write(f"Top {top_n} Templates by Maximum Composite Risk\n")
        f.write("-" * 100 + "\n")
        header = (
            f"{'RANK':<6}{'TEMPLATE':<10}{'SEVERITY':<12}{'MAX_RISK':<12}"
            f"{'AVG_ML':<12}{'AVG_STR':<12}{'COUNT':<8}{'PATTERN_PREVIEW'}"
        )
        f.write(header + "\n")
        f.write("-" * 100 + "\n")

        for rank, (tid, logs) in enumerate(sorted_templates[:top_n], 1):
            max_risk = max(s['composite_risk'] for _, s in logs)
            avg_ml = np.mean([s['ml_score'] for _, s in logs])
            avg_structural = np.mean([s['structural_weight'] for _, s in logs])
            severity_label = classify_risk_level(max_risk)
            pattern_preview = ' '.join(template_info.get(tid, ['?'])[:7])
            row = (
                f"{rank:<6}{tid:<10}{severity_label:<12}{max_risk:<12.4f}"
                f"{avg_ml:<12.4f}{avg_structural:<12.2f}{len(logs):<8}{pattern_preview}"
            )
            f.write(row + "\n")

        f.write("\n")
        f.write("Detailed Template Breakdown\n")
        f.write("-" * 100 + "\n")

        for i, (tid, logs) in enumerate(sorted_templates, 1):
            max_risk = max(s['composite_risk'] for _, s in logs)
            avg_ml = np.mean([s['ml_score'] for _, s in logs])
            avg_structural = np.mean([s['structural_weight'] for _, s in logs])
            top_log_ids = sorted([lid for lid, _ in logs])[:5]
            top_log_ids_str = ', '.join(str(lid) for lid in top_log_ids)
            if len(logs) > 5:
                top_log_ids_str += f", ... (+{len(logs) - 5})"

            f.write(f"{i}. Template {tid}\n")
            f.write(f"   Severity     : {classify_risk_level(max_risk)}\n")
            f.write(f"   Pattern      : {' '.join(template_info.get(tid, []))}\n")
            f.write(f"   Occurrences  : {len(logs):,}\n")
            f.write(f"   Max Risk     : {max_risk:.4f}\n")
            f.write(f"   Avg ML Score : {avg_ml:.4f}\n")
            f.write(f"   Avg Structural: {avg_structural:.4f}\n")
            f.write(f"   Top Log IDs  : {top_log_ids_str}\n")
            f.write("\n")

#FEATURES - TF-IDF Vectorization

def create_tfidf_windows(timeline, num_templates, window_size=50):
    print(f"Creating TF-IDF weighted windows (size={window_size})...")
    window_log_ids = []
    window_template_sequences = []
    
    # Create sliding windows
    for i in range(len(timeline) - window_size + 1):
        window = timeline[i:i + window_size]
        window_log_ids.append([lid for lid, _ in window])
        
        # Create a sequence string for TF-IDF
        template_sequence = ' '.join(str(tid) for _, tid in window)
        window_template_sequences.append(template_sequence)
    # Fit TF-IDF vectorizer
    print(f"Fitting TF-IDF vectorizer on {len(window_template_sequences)} windows...")
    vectorizer = TfidfVectorizer(analyzer='word', token_pattern=r'\d+')
    X_tfidf = vectorizer.fit_transform(window_template_sequences).toarray()
    
    print(f"Created {len(X_tfidf):,} TF-IDF windows")
    print(f"Feature dimensionality: {X_tfidf.shape[1]}")
    
    return X_tfidf, window_log_ids, vectorizer


# MODEL - Dynamic Knee-Point Detection

def find_elbow_point(scores):
    sorted_scores = np.sort(scores)[::-1]  # Descending
    
    # Calculate second derivative to find the "knee"
    diffs = np.diff(sorted_scores)
    second_diffs = np.diff(diffs)
    
    # The elbow is where the second derivative is maximum
    if len(second_diffs) > 0:
        elbow_idx = np.argmax(second_diffs) + 1
    else:
        elbow_idx = int(len(sorted_scores) * 0.01)  # Fallback to 1%
    
    elbow_score = sorted_scores[elbow_idx]
    
    print(f"Anomaly score distribution analysis:")
    print(f"Max score: {sorted_scores[0]:.4f}")
    print(f"Elbow point: {elbow_score:.4f} (position: {elbow_idx}/{len(sorted_scores)})")
    print(f"Top 1%: {sorted_scores[int(len(sorted_scores)*0.01)]:.4f}")
    print(f"Top 5%: {sorted_scores[int(len(sorted_scores)*0.05)]:.4f}")
    
    return elbow_score, elbow_idx


def save_elbow_visual_proof(scores, threshold, elbow_idx, output_path):
    sorted_scores = np.sort(scores)[::-1]
    x = np.arange(len(sorted_scores))
    diffs = np.diff(sorted_scores)
    second_diffs = np.diff(diffs)
    x_second = np.arange(1, len(sorted_scores) - 1)

    fig, axes = plt.subplots(2, 1, figsize=(14, 10), dpi=140)
    axes[0].plot(x, sorted_scores, color="#1f77b4", linewidth=1.5, label="Sorted anomaly scores")
    axes[0].axvline(elbow_idx, color="#d62728", linestyle="--", linewidth=2, label=f"Elbow index: {elbow_idx}")
    axes[0].axhline(threshold, color="#2ca02c", linestyle=":", linewidth=2, label=f"Threshold: {threshold:.4f}")
    axes[0].scatter([elbow_idx], [sorted_scores[elbow_idx]], color="#d62728", s=45, zorder=5)
    axes[0].set_title("Isolation Forest Anomaly Score Distribution with Dynamic Elbow Point")
    axes[0].set_xlabel("Sorted window index")
    axes[0].set_ylabel("Normalized anomaly score")
    axes[0].grid(alpha=0.25)
    axes[0].legend(loc="upper right")

    if len(second_diffs) > 0:
        axes[1].plot(x_second, second_diffs, color="#9467bd", linewidth=1.2, label="Second derivative")
        axes[1].axvline(elbow_idx, color="#d62728", linestyle="--", linewidth=2, label="Detected elbow")
        axes[1].scatter([elbow_idx], [second_diffs[max(0, elbow_idx - 1)]], color="#d62728", s=45, zorder=5)
    axes[1].set_title("Second-Derivative Knee Detection (Maximum Curvature)")
    axes[1].set_xlabel("Sorted window index")
    axes[1].set_ylabel("Second derivative")
    axes[1].grid(alpha=0.25)
    axes[1].legend(loc="upper right")

    fig.tight_layout()
    fig.savefig(output_path, bbox_inches="tight")
    plt.close(fig)


def detect_anomalies_dynamic(X, min_score_override=None):
    print(f"Fitting Isolation Forest with dynamic thresholding...")
    
    clf = IsolationForest(
        n_estimators=150,
        contamination=0.1,  # Start conservative; will be overridden by elbow
        random_state=42,
        n_jobs=-1
    )
    clf.fit(X)
    
    # Get scores
    scores = clf.decision_function(X)
    anomaly_scores = -scores
    
    # Normalize to [0, 1]
    min_score = np.min(anomaly_scores)
    max_score = np.max(anomaly_scores)
    normalized_scores = (anomaly_scores - min_score) / (max_score - min_score + 1e-10)
    
    # Find dynamic threshold
    if min_score_override is not None:
        threshold = min_score_override
        elbow_idx = int(np.argmin(np.abs(np.sort(normalized_scores)[::-1] - threshold)))
        print(f"Using user-specified threshold: {threshold:.4f}")
    else:
        threshold, elbow_idx = find_elbow_point(normalized_scores)
        print(f"Dynamic threshold detected: {threshold:.4f}")
    
    return normalized_scores, threshold, elbow_idx



# LAYER 4: ALERTING - Composite Risk Scoring

def calculate_structural_weight(template_count, total_logs):
    if total_logs <= 0:
        return 1.0

    frequency = template_count / total_logs
    if frequency < 0.005:
        return 2.0
    if frequency < 0.05:
        return 1.5
    return 1.0


def calculate_composite_risk(ml_score, structural_weight):
    return ml_score * structural_weight


def localize_anomalies(timeline, window_scores, window_log_ids, num_templates,
                          template_info, threshold):
    print(f"Localizing anomalies with composite risk scoring...")
    
    # Get template frequencies
    template_counts = np.zeros(num_templates)
    for _, tid in timeline:
        template_counts[tid] += 1
    max_count = np.max(template_counts)
    
    lid_to_tid = {lid: tid for lid, tid in timeline}
    log_scores = defaultdict(float)
    log_structural_weights = defaultdict(float)
    
    # For each anomalous window
    for score, log_ids in zip(window_scores, window_log_ids):
        if score < threshold:
            continue  # Skip non-anomalous windows
        
        for lid in log_ids:
            tid = lid_to_tid[lid]
            count = template_counts[tid]
            relative_freq = count / max_count
            
            # Apply rarity multiplier
            rarity_multiplier = (1.0 - relative_freq) ** 4
            adjusted_score = score * rarity_multiplier
            
            if adjusted_score > log_scores[lid]:
                log_scores[lid] = float(adjusted_score)
                
                # Calculate structural rarity weight for this template
                structural_weight = calculate_structural_weight(count, len(timeline))
                log_structural_weights[lid] = structural_weight
    
    print(f"Mapped {len(log_scores):,} anomalous logs with composite scoring")
    
    # Calculate composite risk for each log and filter dead weight
    composite_scores = {}
    for lid, ml_score in log_scores.items():
        structural_weight = log_structural_weights[lid]
        composite_risk = calculate_composite_risk(ml_score, structural_weight)
        
        # STRICT FILTER: Only keep logs with a meaningful risk score
        if composite_risk >= 0.01:
            composite_scores[lid] = {
                'ml_score': ml_score,
                'structural_weight': structural_weight,
                'composite_risk': composite_risk
            }
    
    return composite_scores


def print_report(composite_scores, timeline, template_info, top_count=20):

    lid_to_tid = {lid: tid for lid, tid in timeline}
    
    # Group by template
    grouped = defaultdict(list)
    for lid, scores_dict in composite_scores.items():
        tid = lid_to_tid[lid]
        grouped[tid].append((lid, scores_dict))
    
    # Sort templates by max composite risk
    sorted_templates = sorted(
        grouped.items(),
        key=lambda x: max(scores_dict['composite_risk'] for _, scores_dict in x[1]),
        reverse=True
    )
    
    print("\n" + "="*90)
    print("ENHANCED ISOLATION FOREST ANOMALY DETECTION REPORT (v2)")
    print("Composite Risk Score = ML Anomaly Score * Structural Weight")
    print("="*90)
    print(f"Total events analyzed: {len(timeline):,}")
    print(f"Anomalous logs detected: {len(composite_scores):,}")
    print("="*90 + "\n")
    
    print(f"{'RANK':<5} {'TEMPLATE':<12} {'ML SCORE':<12} {'STRUCTURAL':<12} {'RISK':<12} {'COUNT':<8} {'TOP LOG IDs':<40}")
    print("─" * 100)
    
    for i, (tid, logs) in enumerate(sorted_templates[:top_count], 1):
        max_composite = max(scores_dict['composite_risk'] for _, scores_dict in logs)
        avg_ml = np.mean([scores_dict['ml_score'] for _, scores_dict in logs])
        avg_structural = np.mean([scores_dict['structural_weight'] for _, scores_dict in logs])
        
        log_ids = sorted([lid for lid, _ in logs])[:3]
        log_ids_str = ", ".join(map(str, log_ids))
        if len([lid for lid, _ in logs]) > 3:
            log_ids_str += f" +{len([lid for lid, _ in logs]) - 3}"
        
        print(f"{i:<5} {tid:<12} {avg_ml:<12.4f} {avg_structural:<12.2f} {max_composite:<12.4f} {len(logs):<8} {log_ids_str:<40}")
    
    print("\n")
    return sorted_templates


# MAIN ORCHESTRATION

def  load_and_reconstruct_timeline(templates_json):
    print(f"Loading and parsing {templates_json}...")
    with open(templates_json, 'r') as f:
        templates = json.load(f)
    
    log_to_template = {}
    template_info = {}
    
    for template in templates:
        t_id = template['id']
        template_info[t_id] = template.get('pattern', ['<UNKNOWN>'])
        for log_id in template['log_ids']:
            log_to_template[int(log_id)] = t_id
    
    sorted_log_ids = sorted(log_to_template.keys())
    timeline = [(lid, log_to_template[lid]) for lid in sorted_log_ids]
    
    num_templates = max(template_info.keys()) + 1
    
    print(f"Reconstructed timeline: {len(timeline):,} events, {num_templates} templates")
    
    return timeline, num_templates, template_info


def main():
    parser = argparse.ArgumentParser(
        description="Enhanced Isolation Forest with TF-IDF, Dynamic Thresholding, and Composite Risk Scoring"
    )
    parser.add_argument('--templates', type=str, required=True, help="Path to templates.json")
    parser.add_argument('--window-size', type=int, default=50, help="Log window size (default: 50)")
    parser.add_argument('--min-anomaly-score', type=float, default=None,
                       help="Manual anomaly score threshold (overrides elbow detection)")
    
    args = parser.parse_args()
    
    if not Path(args.templates).exists():
        print(f"[!] Error: {args.templates} not found")
        return
    
    # Step 1: Load timeline
    timeline, num_templates, template_info = load_and_reconstruct_timeline(args.templates)
    
    # Step 2: Create TF-IDF weighted windows
    X_tfidf, window_log_ids, _ = create_tfidf_windows(timeline, num_templates, args.window_size)
    
    # Step 3: Train with dynamic thresholding
    window_scores, threshold, elbow_idx = detect_anomalies_dynamic(X_tfidf, args.min_anomaly_score)
    
    # Step 4: Localize with composite risk scoring
    composite_scores = localize_anomalies(
        timeline, window_scores, window_log_ids, num_templates,
        template_info, threshold)
    
    if len(composite_scores) == 0:
        print("[!] No anomalies detected above threshold")
        return
    
    # Step 5: Print enhanced report
    sorted_templates = print_report(composite_scores, timeline, template_info)
    
    # Step 6: Save results
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # elbow_plot_path = f"iforest_v2_elbow_proof_{timestamp}.png"
    # save_elbow_visual_proof(window_scores, threshold, elbow_idx, elbow_plot_path)
    # print(f"Elbow visual proof saved to {elbow_plot_path}")
    
    # JSON output grouped by template
    output_json = f"iforest_v2_anomalies_{timestamp}.json"
    output_data = []
    
    for tid, logs in sorted_templates:
        log_list = [(lid, scores_dict) for lid, scores_dict in logs]
        
        output_data.append({
            "template_id": tid,
            "pattern": template_info.get(tid, []),
            "total_anomalous_occurrences": len(log_list),
            "statistics": {
                "max_composite_risk": round(max(s['composite_risk'] for _, s in log_list), 4),
                "avg_ml_score": round(np.mean([s['ml_score'] for _, s in log_list]), 4),
                "avg_structural_weight": round(np.mean([s['structural_weight'] for _, s in log_list]), 4),
            },
            "log_details": [
                {
                    "log_id": int(lid),
                    "ml_score": round(scores_dict['ml_score'], 4),
                    "structural_weight": round(scores_dict['structural_weight'], 4),
                    "composite_risk": round(scores_dict['composite_risk'], 4)
                }
                for lid, scores_dict in sorted(log_list, key=lambda x: x[1]['composite_risk'], reverse=True)[:10]
            ]
        })
    
    with open(output_json, 'w') as f:
        json.dump(output_data, f, indent=2)
    
    print(f"\nJSON report saved to {output_json}")

    # Enhanced text report
    output_txt = f"iforest_v2_report_{timestamp}.txt"
    text_report(
        output_txt,
        timeline,
        threshold,
        composite_scores,
        sorted_templates,
        template_info
    )
    print(f"Text report saved to {output_txt}")
    print(f"\nDetection complete!")


if __name__ == "__main__":
    main()
