# Distinx

**Distinx** is an explainable log parsing and anomaly detection framework built around the principle of **distinguishability-aware template extraction**.

It transforms raw system logs into structured event templates while preserving traceability to the original log lines, then identifies unusual behavior using unsupervised anomaly detection.

Designed for noisy, concurrent, and large-scale distributed system logs, Distinx combines a high-performance Go parser with an optional Python Isolation Forest detector to support research, benchmarking, and operational investigations.

## Why Distinx?

Traditional log parsers often merge messages that appear syntactically similar but represent fundamentally different system states.

Distinx introduces distinguishability-aware parsing techniques that:

* Preserve semantically meaningful differences between log events
* Prevent contradictory messages from collapsing into the same template
* Maintain traceability from templates back to original log IDs
* Support explainable anomaly investigation
* Scale to large log datasets through memory-safe streaming

## Key Features

### Parsing

* Extracts reusable templates from unstructured logs
* Masks dynamic values such as IP addresses, paths, IDs, numbers, and hexadecimal values
* Uses tree-based grouping, deduplication, and semantic template merging
* Prevents contradictory messages from merging through an antonym/polarity guard
* Preserves template-to-log traceability

### Scalability

* Automatically switches to memory-safe streaming for files of 512 MiB or larger
* Designed for large distributed-system log datasets

### Anomaly Detection

* Uses TF-IDF event windows and Isolation Forest
* Selects anomaly thresholds automatically through elbow detection
* Maps anomaly scores back to exact templates and source log IDs
* Produces explainable JSON and human-readable reports

## Architecture

```text
Raw log file
    |
    v
Go parser (main.go + parser/parser.go)
    |
    +-- templates.json
    +-- templates.csv
    +-- metadata.json
    |
    v
Python detector (ForestModel/detect_anomalies.py)
    |
    +-- iforest_v2_anomalies_<timestamp>.json
    +-- iforest_v2_report_<timestamp>.txt
```

The parser and detector are intentionally separate. Template-quality benchmarks evaluate the parser, while labeled normal/anomaly benchmarks are required to evaluate anomaly detection.

## Requirements

### Parser

- [Go](https://go.dev/dl/) 1.21 or later

The Go parser uses only the standard library.

### Anomaly Detector

- Python 3.9 or later
- NumPy
- Matplotlib
- scikit-learn

Create an isolated Python environment and install the detector dependencies:

```bash
python -m venv .venv
```

PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install numpy matplotlib scikit-learn
```

Linux or macOS:

```bash
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install numpy matplotlib scikit-learn
```

Install `pandas` and `scipy` as well if you intend to use the benchmark utilities:

```bash
python -m pip install pandas scipy
```

## Quick Start

Run commands from the repository root so the parser can load `antonyms.json`.

### 1. Parse a Log File

The repository includes several sample logs under `testdata/`. Start with the 2,000-line HDFS dataset:

```bash
go run . -input testdata/HDFS_2k.log
```

The parser prints a summary and creates a timestamped session:

```text
output/
+-- s_<timestamp>_<session-id>/
    +-- metadata.json
    +-- templates.csv
    +-- templates.json
```

To parse your own file:

```bash
go run . -input path/to/application.log -output output
```

### 2. Run Anomaly Detection

Pass the generated `templates.json` file to the Python detector:

```bash
python ForestModel/detect_anomalies.py \
  --templates output/s_<timestamp>_<session-id>/templates.json
```

PowerShell uses a backtick for multi-line commands:

```powershell
python ForestModel/detect_anomalies.py `
  --templates output/s_<timestamp>_<session-id>/templates.json
```

The detector writes its JSON and text reports to the current working directory.

## Parser CLI

```text
go run . -input <log-file> [options]
```

| Option | Default | Description |
| --- | --- | --- |
| `-input` | Required | Path to the raw log file |
| `-output` | `output` | Base directory for generated session folders |
| `-tree` | `false` | Print the extracted parse-tree structure |
| `-antonym` | `true` | Protect opposite-polarity messages from semantic merging |

Examples:

```bash
go run . -input testdata/Linux_2k.log -tree
go run . -input testdata/Android_2k.log -antonym=false
go run . -input path/to/large.log -output experiments
```

## Detector CLI

```text
python ForestModel/detect_anomalies.py --templates <templates.json> [options]
```

| Option | Default | Description |
| --- | --- | --- |
| `--templates` | Required | Parser-generated `templates.json` |
| `--window-size` | `50` | Number of consecutive events in each TF-IDF window |
| `--min-anomaly-score` | Dynamic | Manual normalized threshold that overrides elbow detection |

Example with custom settings:

```bash
python ForestModel/detect_anomalies.py \
  --templates output/s_<session>/templates.json \
  --window-size 100 \
  --min-anomaly-score 0.80
```

## Input and Output

### Input Logs

Distinx accepts plain-text logs with one event per line. Empty lines and lines beginning with `#` are skipped. The parser recognizes common log-level anchors such as `INFO`, `WARN`, `ERROR`, `FATAL`, `DEBUG`, and `TRACE`, with timestamp and token-based fallbacks for other formats.

The `testdata/` directory contains:

| Dataset | Purpose |
| --- | --- |
| `HDFS_2k.log` | Small HDFS parser and detector demonstration |
| `Hadoop_2k.log` | LogHub-style Hadoop sample |
| `Android_2k.log` | LogHub-style Android sample |
| `Linux_2k.log` | LogHub-style Linux/syslog sample |

Larger local datasets used in experiments are excluded from Git by `.gitignore`.

### Parser Artifacts

| File | Contents |
| --- | --- |
| `templates.json` | Template IDs, token patterns, counts, source log IDs, line numbers, and sample logs |
| `templates.csv` | Spreadsheet-friendly template summary |
| `metadata.json` | Session ID, input path, counts, merge statistics, and runtime |

Dynamic values in a template are represented by `<*>`.

### Detector Artifacts

| File | Contents |
| --- | --- |
| `iforest_v2_anomalies_<timestamp>.json` | Anomalous templates, risk statistics, and top affected log IDs |
| `iforest_v2_report_<timestamp>.txt` | Human-readable severity and template report |

The detector's composite risk is the normalized Isolation Forest score multiplied by a structural rarity weight.

## Benchmarking

Evaluation tools are available under `evaluation/`. They require official structured LogHub ground-truth CSV files, which are not included in this repository.

For a strict HDFS LogHub_2k parser comparison:

```bash
python evaluation/run_loghub2k_hdfs_compare.py \
  --templates-json output/s_<session>/templates.json \
  --groundtruth path/to/HDFS_2k.log_structured.csv
```

For the four-dataset Drain-style comparison, provide the workspace containing the expected LogHub data and override each generated template CSV:

```bash
python evaluation/compare_with_drain_benchmark.py \
  --base-dir path/to/workspace \
  --hadoop-templates output/s_<hadoop-session>/templates.csv \
  --android-templates output/s_<android-session>/templates.csv \
  --linux-templates output/s_<linux-session>/templates.csv \
  --hdfs-templates output/s_<hdfs-session>/templates.csv
```

See [evaluation/DRAIN_BENCHMARK_EVALUATION.md](evaluation/DRAIN_BENCHMARK_EVALUATION.md) for the evaluation protocol and [docs/END_TO_END_2K_VERIFICATION.md](docs/END_TO_END_2K_VERIFICATION.md) for the recorded 2k verification run.

## Repository Structure

```text
.
+-- main.go                         # Parser CLI entry point
+-- go.mod                          # Go module definition
+-- parser/
|   +-- parser.go                   # Parsing, merging, and output logic
+-- ForestModel/
|   +-- detect_anomalies.py         # Isolation Forest anomaly detector
+-- evaluation/                     # Benchmark and visualization utilities
+-- docs/                           # Architecture and experiment documentation
+-- diagrams/                       # PlantUML design diagrams
+-- testdata/                       # Sample and local benchmark logs
+-- output/                         # Generated parser sessions
+-- antonyms.json                   # Semantic merge guard vocabulary
```

## Development

Format and compile-check the Go code:

```bash
go fmt ./...
go test ./...
```

Display command help:

```bash
go run . -h
python ForestModel/detect_anomalies.py --help
```

The repository currently has no automated Go test files; `go test ./...` verifies that all packages compile.

## Troubleshooting

### `antonyms.json` cannot be loaded

Run the parser from the repository root. The file is resolved relative to the current working directory. Parsing continues without the semantic guard if the file cannot be loaded.

### Windows reports a Unicode encoding error

Enable UTF-8 mode before running the detector:

```powershell
$env:PYTHONUTF8 = "1"
python ForestModel/detect_anomalies.py --templates path/to/templates.json
```

### The detector fails on a very short input

The input must contain at least as many parsed events as `--window-size`. Reduce the window size for small datasets.

### Benchmark ground truth is missing

Download or prepare the corresponding structured LogHub CSV and pass its path explicitly. Parser output alone is not ground truth.

## Scope and Limitations

- Detection quality depends on the selected window size and parser stability.
- Isolation Forest identifies statistical outliers; it does not prove that an event is operationally harmful.
- The detector does not model full temporal causality across distributed components.
- Parser benchmarks and anomaly-detection benchmarks measure different objectives and should be reported separately.
- Generated output and large local datasets may require substantial disk space.

## Further Reading

- [Project Overview](docs/PROJECT_OVERVIEW_DETAILED.md)
- [Technical Deep Dive](docs/PROJECT_TECHNICAL_DEEP_DIVE.md)
- [End-to-End 2k Verification](docs/END_TO_END_2K_VERIFICATION.md)
- [Drain Benchmark Evaluation Protocol](evaluation/DRAIN_BENCHMARK_EVALUATION.md)
- [HDFS and Drain Comparison](evaluation/HDFS_DRAIN_COMPARISON.md)
