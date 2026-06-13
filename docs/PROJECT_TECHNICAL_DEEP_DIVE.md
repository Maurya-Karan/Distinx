# Distinx Technical Deep Dive

## 1. System Architecture

Distinx is built around a parser-plus-detector architecture.

- The parser in Go reconstructs structure from raw logs and groups them into templates.
- The ForestModel in Python analyzes those templates as a statistical stream.
- The final anomaly output is mapped back to exact Log IDs so results remain actionable.

The design intentionally avoids relying on a sequence model because HDFS logs are concurrent, not strictly chronological in meaning.

## 2. Parser Internals

### Core Data Structures

The parser uses these core types:

- `LogEntry` - one raw log line with ID, raw text, tokens, and line number
- `Template` - one extracted log pattern with its Log IDs and samples
- `SessionMetadata` - run metadata such as counts, timing, and merge stats
- `TreeNode` - tree node used for hierarchical template building
- `Parser` - main state container for patterns, templates, and runtime settings

### Parsing Pipeline

The parser pipeline works in the following order:

1. Read the input log file.
2. Split each line into header and body.
3. Tokenize and normalize the body.
4. Insert normalized tokens into a forest of tree nodes.
5. Compress branches when a node becomes too broad.
6. Extract template paths from leaf nodes.
7. Deduplicate exact duplicates.
8. Merge similar templates using distinguishability rules.
9. Save JSON, CSV, and metadata outputs.

### Header and Body Splitting

The parser first tries to find a known log level anchor such as `INFO`, `WARN`, `ERROR`, `DEBUG`, or `TRACE`. If that fails, it uses a timestamp heuristic. If that also fails, it falls back to the first non-variable token.

This matters because the parser must separate metadata from the actual message body before normalization.

### Tokenization and Normalization

Tokens are split on whitespace and then trimmed of punctuation. The key method is `isVariable(token)`, which decides whether a token should be replaced by `<*>`.

The current rules combine lexical and structural heuristics:

- numeric tokens are variables
- IP addresses are variables
- file paths are variables
- hex strings are variables
- long alphanumeric IDs are variables
- email-like tokens are variables
- dense dotted tokens are usually variables
- structural anchors only remain static when they look like real language components

The important fix here is that colon-suffixed tokens are no longer blindly protected. A token such as `src:` can stay static, but an IP-like token such as `10.251.194.102:` can fall through to the dotted-token rule instead of exploding the template space.

### Structural Token Logic

The helper `isStructuralToken(token)` is used during merge control. It checks only shape, not meaning.

The current structural tests are:

- anchor suffixes such as `:` or `=` only count when the token contains letters
- dot-separated names with zero digits are treated as namespaces or class paths
- mixed-case alphabetic identifiers are treated as structural components

This reduces the risk of merging away meaningful names such as `PacketResponder`, `addStoredBlock`, or `java.nio.channels.SocketChannel`.

### Tree Compression

The parser compresses broad tree nodes to reduce template explosion. When a node has too many children, it replaces them with a wildcard branch.

Important implementation details:

- compression does not happen above the root cluster key level
- tree merging preserves Log IDs from child branches
- extracted templates include up to 10 sample raw logs
- recursive extraction copies the current branch path before appending children, so sibling branches do not overwrite each other in Go slice memory

### Template Merging

The merge stage uses `CalculateDistinguishability(tokens1, tokens2)` to compare two templates.

The score is a weighted combination of:

- Jaccard overlap
- LCS similarity
- positional similarity

The method also enforces hard constraints:

- different root cluster keys cannot merge
- antonym-conflicting templates cannot merge
- structural tokens cannot be collapsed into wildcards if they disagree

This is what prevents a template like `java.io.IOException: Could not read` from collapsing into a generic wildcard form.

### Output Generation

The parser now writes three files into a session directory:

- `templates.json`
- `templates.csv`
- `metadata.json`

The session directory name includes a timestamp and generated session ID.

The CSV file is especially useful for manual inspection because it contains:

- template_id
- pattern
- count
- log_ids
- line_numbers
- sample_raw_logs

## 3. ForestModel Internals

### Input Reconstruction

The detector loads `templates.json` and reconstructs a chronological timeline by sorting all log IDs.

Each template becomes a template ID in the timeline sequence.

### Layer 1: Regex Masking

`TemplateNormalizer` applies regex masking before analysis.

Patterns include:

- block IDs
- hex values
- IPv4 addresses
- file paths
- UUIDs
- dates
- times

This removes dynamic noise before downstream scoring.

### Layer 2: TF-IDF Windows

`create_tfidf_windows()` converts overlapping windows into TF-IDF vectors.

Why this matters:

- raw counts make heartbeat logs dominate the signal
- TF-IDF suppresses frequent templates
- rare templates keep stronger weight

Each window is represented as a sequence of template IDs, then vectorized.

### Layer 3: Dynamic Thresholding

`detect_anomalies_dynamic()` trains Isolation Forest and then uses elbow detection on the score distribution.

The score normalization steps are:

- compute decision_function scores
- invert so higher means more anomalous
- scale scores into the [0, 1] range
- sort scores descending
- compute the second derivative
- choose the elbow point as the natural threshold

This replaces the hardcoded contamination setting used in simpler detectors.

### Layer 4: Structural Risk Scoring

`calculate_structural_weight()` assigns risk from template rarity instead of hardcoded English keywords.

The current thresholds are:

- frequency < 0.5% of total logs -> weight 2.0
- frequency < 5% of total logs -> weight 1.5
- otherwise -> weight 1.0

The final alert score is:

`composite_risk = ml_score * structural_weight`

This keeps the detector language-agnostic while still emphasizing rare templates.

### Localization

The detector maps each anomalous window back to the specific logs inside it.

The process is:

- keep only windows above threshold
- propagate the window score to each log in the window
- apply a rarity multiplier based on template frequency
- keep the maximum score seen for each Log ID
- filter out dead weight with a final composite threshold

The latest code uses a strict `composite_risk >= 0.01` cut-off so zero-score heartbeat entries do not remain in the output.

## 4. Main Formulas

### Similarity and Distinguishability

The parser uses an LCS-based and set-based mixture:

`baseScore = 0.5 * LCS_similarity + 0.3 * Jaccard_similarity + 0.2 * positional_similarity`

The score is then rejected entirely if antonym conflicts or protected structural mismatches are detected.

### Rarity Multiplier

For each template in a window:

`rarity_multiplier = (1 - relative_frequency)^4`

This strongly suppresses very common heartbeat templates.

### Composite Risk

`composite_risk = ml_score * structural_weight`

This makes a rare exception more important than a rare success message.

## 5. Latest Observed Results

The enhanced detector has already been run successfully on a 1,000,000-event HDFS dataset.

Observed output from the latest successful run:

- 37 reconstructed templates in the detector timeline
- 999,951 TF-IDF windows
- dynamic elbow threshold around 0.8536
- 213 anomalous logs reported before the final strict low-risk filter
- JSON and text reports were saved successfully

The parser and detector pipeline are therefore operational and not just theoretical.

### Streaming Parse Mode

The Go parser now enables a memory-safe streaming path for very large inputs. When the input file is large enough, it parses line-by-line instead of materializing the full `LogEntry` list in memory.

This matters for very large raw logs such as `testdata/HDFS.log`, which previously exhausted memory in the non-streaming path.

## 5.1 Parser Benchmark Result (LogHub_2k HDFS)

Using the LogHub_2k HDFS benchmark and Logparser-compatible pair-counting evaluation:

- Ground-truth rows: 2,000
- LogPass templates: 18
- Precision: 1.000000
- Recall: 0.997084
- F1-measure: 0.998540
- Parsing accuracy: 0.627500

Drain reference on the same benchmark row:

- F1-measure: 0.999984
- Parsing accuracy: 0.997500

Interpretation:

- F1 is very close to Drain, indicating high-quality grouping overlap.
- Accuracy is lower due to exact-match fragmentation from tiny split clusters.

## 5.2 Fresh 2k Dataset Verification

The current end-to-end verification pass was run on the four `*_2k.log` files in `testdata/`.

Observed parser benchmark results:

- Hadoop_2k: F1 `0.887903`, Accuracy `0.693500`
- Android_2k: F1 `0.921809`, Accuracy `0.479500`
- Linux_2k: F1 `0.408146`, Accuracy `0.167000`
- HDFS_2k: F1 `0.999982`, Accuracy `0.997000`

Observed detector runs completed successfully for all four datasets and produced JSON/TXT anomaly reports.

These results should be used as the current verified baseline for the dissertation documentation.

This section is strictly parser benchmarking and should not be used as a direct anomaly-detection claim.

## 5.3 Anomaly Benchmark Scope

Anomaly detection must be evaluated on labeled anomaly targets (normal vs anomaly), such as block-level labeled HDFS traces.

Key rule:

- Do not merge parser benchmark numbers with anomaly benchmark numbers in one conclusion sentence.
- Report parser quality and anomaly quality in two separate result tables.

## 6. Output Artifacts

### Parser Session Output

A typical parser session directory contains:

- `templates.json`
- `templates.csv`
- `metadata.json`

### Detector Output

A typical detector run produces:

- `iforest_v2_anomalies_<timestamp>.json`
- `iforest_v2_report_<timestamp>.txt`

### Evaluation Tooling Output

Benchmark and comparison tooling is maintained under `evaluation/`.

## 7. Practical Interpretation

What the system means in practice:

- If a log line is structurally unique, the parser keeps it visible.
- If a pattern is common and healthy, the detector suppresses it.
- If a rare failure appears, the detector boosts its priority.
- If a benign success message appears in an anomalous window, the semantic layer reduces its importance.

## 8. Limitations

The current design is strong, but not perfect.

- It still depends on window size.
- It uses predefined semantic keywords.
- It does not model full temporal causality.
- It assumes the parser produces stable templates.
- Parser benchmark accuracy is sensitive to singleton template fragmentation even when grouping-level F1 is high.

## 9. Why This Design Is Defensible

This architecture is defensible for a dissertation because it is:

- explainable
- reproducible
- unsupervised
- efficient on large logs
- grounded in both parsing theory and anomaly detection theory

It is also practical enough to run on a 1M-event dataset without training a deep model.

The evaluation strategy is also defensible because it explicitly separates:

- parser-template benchmarking (LogHub_2k style), and
- anomaly detection benchmarking (labeled anomaly targets).
