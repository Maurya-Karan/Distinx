# End-to-End 2k Verification

## Scope

This document records the current verified end-to-end run for the four `*_2k.log` datasets in `testdata/`:

- `Hadoop_2k.log`
- `Android_2k.log`
- `Linux_2k.log`
- `HDFS_2k.log`

The verification covered:

1. Go parser execution
2. Python anomaly detection on the generated templates
3. Drain-style parser benchmark comparison

## Parser Runs

Commands used:

```powershell
go run main.go -input testdata/Hadoop_2k.log -antonym=true
go run main.go -input testdata/Android_2k.log -antonym=true
go run main.go -input testdata/Linux_2k.log -antonym=true
go run main.go -input testdata/HDFS_2k.log -antonym=true
```

Generated parser sessions:

- Hadoop_2k: `output/s_20260414_222212_3dfd1496`
- Android_2k: `output/s_20260414_222218_4add72f8`
- Linux_2k: `output/s_20260414_222227_b13580cf`
- HDFS_2k: `output/s_20260414_222251_6400379b`

Parser results:

| Dataset | Total Logs | Templates | Merged Templates | Duration |
|---------|------------|-----------|------------------|----------|
| Hadoop_2k | 2,000 | 106 | 105 | 36 ms |
| Android_2k | 2,000 | 200 | 199 | 95 ms |
| Linux_2k | 2,000 | 132 | 121 | 50 ms |
| HDFS_2k | 2,000 | 14 | 14 | 25 ms |

## Detector Runs

Commands used:

```powershell
python ForestModel/detect_anomalies.py --templates output/s_20260414_222212_3dfd1496/templates.json
python ForestModel/detect_anomalies.py --templates output/s_20260414_222218_4add72f8/templates.json
python ForestModel/detect_anomalies.py --templates output/s_20260414_222227_b13580cf/templates.json
python ForestModel/detect_anomalies.py --templates output/s_20260414_222251_6400379b/templates.json
```

Each run completed successfully and wrote JSON/TXT anomaly reports.

## Drain-Style Benchmark

Command used:

```powershell
python evaluation/compare_with_drain_benchmark.py --hadoop-templates output/s_20260414_222212_3dfd1496/templates.csv --android-templates output/s_20260414_222218_4add72f8/templates.csv --linux-templates output/s_20260414_222227_b13580cf/templates.csv --hdfs-templates output/s_20260414_222251_6400379b/templates.csv
```

Current verified parser benchmark results:

| Dataset | Templates | Missing | Precision | Recall | F1 | Accuracy |
|---------|-----------|---------|-----------|--------|----|----------|
| Hadoop_2k | 105 | 1 | 0.995968 | 0.800993 | 0.887903 | 0.693500 |
| Android_2k | 199 | 1 | 0.972191 | 0.876392 | 0.921809 | 0.479500 |
| Linux_2k | 121 | 1 | 0.688926 | 0.289966 | 0.408146 | 0.167000 |
| HDFS_2k | 14 | 0 | 0.999988 | 0.999976 | 0.999982 | 0.997000 |

## Interpretation

- HDFS_2k remains near the Drain reference and is the strongest parser result.
- Hadoop_2k and Android_2k are usable but still have room for parser refinement.
- Linux_2k is the current weakest 2k dataset and remains the main tuning target.
- The anomaly detector completed successfully for all four datasets, confirming the full pipeline works end to end on the 2k logs.

## Notes

- The parser now supports a memory-safe streaming path for very large files, but the verified end-to-end documentation here focuses on the `*_2k.log` datasets.
- Semantic risk handling in the anomaly detector is now language-agnostic and based on structural rarity rather than hardcoded English keyword lists.
