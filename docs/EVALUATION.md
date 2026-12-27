# Model evaluation

Validated performance numbers are not published yet. Use `scripts/evaluate_model.py` on a held-out dataset before making any detection-rate claim.

## Dataset layout

Create one subfolder per family label. Folder names must match `models/class_names.json`:

    dataset/
      Allaple.A/
        sample1.png
        sample2.png
      Yuner.A/
        sample1.png
      ...

The input images are the same style of rasterized samples used to train the family classifier. Do not reuse training images in the evaluation set.

## Run

    python scripts/evaluate_model.py --data-dir path/to/dataset --output-dir evaluation-output

Optional flags:

- `--limit N` evaluates only the first N images (quick smoke run).
- `--model-path` and `--classes-path` override the default model files.

Outputs:

- `evaluation-output/metrics.json` — all figures, per-class scores, and the confusion matrix.
- `evaluation-output/metrics.md` — a short report table.

## Reported figures

- Accuracy, macro-F1, weighted-F1
- Per-class precision, recall, F1, and support
- Confusion matrix
- Expected calibration error (10 confidence bins)
- Mean logit energy (an uncalibrated out-of-distribution signal)
- p50 and p95 inference latency in milliseconds

## Rules for honest reporting

- Describe the dataset source, sampling, split method, and licensing.
- Separate benign files and unseen families from the 25 closed-set classes.
- Report false-positive and false-negative rates on a realistic distribution.
- Label the 70% and 80% confidence cutoffs as heuristic until calibrated.
- Never use the synthetic fixtures in `samples/generated/` as evaluation data.
