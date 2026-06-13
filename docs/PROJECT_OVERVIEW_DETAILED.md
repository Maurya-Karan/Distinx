# LogPass Project Overview

## What This Project Is

LogPass is a log parsing and anomaly detection project for distributed HDFS logs. It takes raw logs, reconstructs them into structured templates, and then applies a statistical anomaly detector that is designed for concurrent systems rather than sequential ones.

The project has two main halves:

- A Go parser that turns raw log lines into template sessions.
- A Python ForestModel that detects anomalies from the parsed template stream.

Together, they solve three problems that appear in real distributed logs:

- Dynamic values such as IPs, block IDs, paths, UUIDs, and hex strings create template explosion.
- Concurrent log interleaving makes sequence-based models fragile.
- Rare but important failure messages need semantic prioritization, not just raw rarity scores.

## End-to-End Flow

1. Raw log files are read from `testdata/` or another input source.
2. `parser/parser.go` reconstructs log structure and compresses repeated patterns into templates.
3. The parser saves a session folder containing `templates.json`, `templates.csv`, and `metadata.json`.
4. `ForestModel/detect_anomalies.py` loads the templates, rebuilds the timeline, and scores windows with Isolation Forest.
5. The detector produces anomaly reports grouped by template and log ID.

## Main Components

### Parser

The Go parser is the structure-extraction layer. Its job is to decide which tokens are stable and which tokens should be masked or merged. It uses:

- tokenization and normalization
- structural rules for anchors, namespaces, and CamelCase identifiers
- tree-based grouping of repeated patterns
- similarity-based template merging
- session output generation

### ForestModel

The ForestModel is the anomaly detector. It works on the templates produced by the parser and uses a 4-layer design:

- Layer 1: regex masking and distinguishability-based normalization
- Layer 2: TF-IDF weighted sliding windows
- Layer 3: Isolation Forest with dynamic elbow thresholding
- Layer 4: composite risk scoring with structural rarity weighting

### Comparison Tooling

Benchmark and comparison tooling is currently maintained under `evaluation/`, including:

- `evaluation/compare_with_drain_benchmark.py` for Drain-style parser benchmarking
- `evaluation/run_loghub2k_hdfs_compare.py` for strict LogHub_2k HDFS comparison

## What Makes It Different

Most log anomaly projects either rely on a fragile sequence model or on raw count-based clustering. LogPass is different because it combines structural parsing with statistical detection.

- It does not assume strict log order.
- It does not require labeled training data.
- It preserves exact Log ID localization.
- It gives human-readable explanations for alerts.

## Outputs Produced by the Parser

The parser saves one session folder per run. That folder contains:

- `templates.json` - machine-readable templates and log IDs
- `templates.csv` - spreadsheet-friendly template summary
- `metadata.json` - session metadata such as input file, counts, timing, and merge statistics

This is important because the CSV file is useful for manual review and the JSON file is useful for downstream automation.

## Outputs Produced by the Detector

The enhanced detector writes two result files per run:

- `iforest_v2_anomalies_<timestamp>.json`
- `iforest_v2_report_<timestamp>.txt`

These files show the anomaly score, structural weight, composite risk, template pattern, and the most suspicious Log IDs.

## Observed Behavior

The current project state has already demonstrated that the enhanced detector can process large HDFS logs and produce a compact anomaly report. The current parser also supports a memory-safe streaming path for very large inputs, while the 2k benchmark datasets still use the regular in-memory path.

The earlier LSTM baseline is still the comparison point for anomaly detection quality, but the parser benchmark and detector benchmark must remain separate in the thesis narrative.

## Benchmark Interpretation

The LogHub_2k HDFS comparison is a parser benchmark, not a full anomaly-finding benchmark. LogPass currently performs very well on template recovery for HDFS_2k, but that result should be used to support the structural parsing objective, not the anomaly detection objective.

For anomaly finding, the framework still needs a separate evaluation on a labeled anomaly-detection benchmark where normal and abnormal behavior are the target labels.

### Current Benchmark Snapshot

- LogHub_2k parser benchmark, fresh 2026-04-14 run:
	- Hadoop_2k: F1 0.887903, Accuracy 0.693500
	- Android_2k: F1 0.921809, Accuracy 0.479500
	- Linux_2k: F1 0.408146, Accuracy 0.167000
	- HDFS_2k: F1 0.999982, Accuracy 0.997000
	- Interpretation: HDFS_2k remains near Drain; Linux_2k is still the weakest dataset and is the current tuning target

- Drain LogHub_2k HDFS reference:
	- F1-measure: 0.999984
	- Parsing accuracy: 0.997500

- Separate local anomaly benchmark (HDFS block labels):
	- This is tracked separately and should not be merged with parser benchmark claims.

## Why The Project Matters

This project is not just a demo. It is a dissertation-ready pipeline for a real distributed-system problem.

- The parser explains how structure is extracted from noisy logs.
- The detector explains how anomalies are found without assuming sequential causality.
- The semantic layer explains why some rare events matter more than others.
- The output files provide evidence that can be used in reports, experiments, and thesis chapters.

## Repository Map

- `main.go` - Go entry point
- `parser/parser.go` - log parser and template builder
- `ForestModel/detect_anomalies.py` - current enhanced Isolation Forest detector
- `testdata/` - sample and benchmark logs
- `output/` - generated parser sessions
- `antonyms.json` - semantic polarity support for template merging

## Short Summary

LogPass is a two-stage pipeline for concurrent log analysis: first it compresses raw logs into structured templates, then it scores those templates for anomaly and business risk. Its main strength is that it keeps exact Log ID traceability while reducing false positives and preserving interpretability.

The LogHub_2k 2k benchmark family validates the parser stage. It does not, by itself, prove the anomaly-finding objective.

In short: parser quality and anomaly detection quality are both supported in this project, but they are evaluated with different benchmarks and must be reported separately.
