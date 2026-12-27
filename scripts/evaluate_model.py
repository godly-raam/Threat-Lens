import argparse
import json
import time
from pathlib import Path

from PIL import Image

IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp", ".tif", ".tiff"}


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[index]


def compute_metrics(true_labels, pred_labels, confidences, class_names, bins=10):
    labels = list(class_names)
    index = {label: i for i, label in enumerate(labels)}
    size = len(labels)
    confusion = [[0 for _ in range(size)] for _ in range(size)]
    for truth, pred in zip(true_labels, pred_labels, strict=True):
        if truth in index and pred in index:
            confusion[index[truth]][index[pred]] += 1

    per_class = {}
    for i, label in enumerate(labels):
        tp = confusion[i][i]
        column = sum(confusion[r][i] for r in range(size))
        row = sum(confusion[i])
        precision = tp / column if column else 0.0
        recall = tp / row if row else 0.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
        per_class[label] = {
            "support": row,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    total = sum(sum(row) for row in confusion)
    correct = sum(confusion[i][i] for i in range(size))
    accuracy = correct / total if total else 0.0
    macro_f1 = sum(per_class[label]["f1"] for label in labels) / size if size else 0.0
    weighted_f1 = (
        sum(per_class[label]["f1"] * per_class[label]["support"] for label in labels) / total
        if total
        else 0.0
    )

    ece = 0.0
    if confidences:
        buckets: list[list[tuple[float, bool]]] = [[] for _ in range(bins)]
        correctness = [t == p for t, p in zip(true_labels, pred_labels, strict=True)]
        for confidence, correct_flag in zip(confidences, correctness, strict=True):
            bucket = min(bins - 1, max(0, int(confidence * bins)))
            buckets[bucket].append((confidence, correct_flag))
        for bucket in buckets:
            if not bucket:
                continue
            avg_conf = sum(item[0] for item in bucket) / len(bucket)
            avg_acc = sum(1 for item in bucket if item[1]) / len(bucket)
            ece += (len(bucket) / len(confidences)) * abs(avg_conf - avg_acc)

    return {
        "samples": total,
        "accuracy": accuracy,
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "ece": ece,
        "per_class": per_class,
        "confusion_matrix": confusion,
        "class_order": labels,
    }


def _collect_samples(data_dir: Path, limit: int | None):
    samples = []
    for class_dir in sorted(p for p in data_dir.iterdir() if p.is_dir()):
        for path in sorted(class_dir.iterdir()):
            if path.suffix.lower() in IMAGE_SUFFIXES:
                samples.append((path, class_dir.name))
                if limit and len(samples) >= limit:
                    return samples
    return samples


def main():
    parser = argparse.ArgumentParser(description="Evaluate the Threat Lens ResNet-50 family classifier.")
    parser.add_argument("--data-dir", required=True, type=Path, help="Directory with one subfolder per class.")
    parser.add_argument("--model-path", default="models/resnet50_malware_model.pth")
    parser.add_argument("--classes-path", default="models/class_names.json")
    parser.add_argument("--output-dir", default=Path("evaluation-output"), type=Path)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    from modules.classifier import MalwareClassifier

    classifier = MalwareClassifier(model_path=args.model_path, classes_path=args.classes_path)
    samples = _collect_samples(args.data_dir, args.limit)
    if not samples:
        raise SystemExit("No labeled image samples found under the data directory.")

    unknown_classes = sorted({label for _, label in samples} - set(classifier.classes))
    if unknown_classes:
        raise SystemExit(f"Classes not present in the model class list: {unknown_classes}")

    true_labels, pred_labels, confidences, latencies, energies = [], [], [], [], []
    for path, label in samples:
        with Image.open(path) as image:
            rgb = image.convert("RGB")
        start = time.perf_counter()
        prediction = classifier.predict(rgb)
        latencies.append((time.perf_counter() - start) * 1000.0)
        true_labels.append(label)
        pred_labels.append(prediction["family"])
        confidences.append(prediction["confidence"] / 100.0)
        energies.append(prediction.get("energy", 0.0))

    metrics = compute_metrics(true_labels, pred_labels, confidences, classifier.classes)
    metrics["latency_ms"] = {
        "p50": _percentile(latencies, 50),
        "p95": _percentile(latencies, 95),
    }
    metrics["energy_mean"] = sum(energies) / len(energies) if energies else 0.0
    metrics["data_dir"] = str(args.data_dir)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    lines = [
        "# Model evaluation",
        "",
        f"- Samples: {metrics['samples']}",
        f"- Accuracy: {metrics['accuracy']:.4f}",
        f"- Macro F1: {metrics['macro_f1']:.4f}",
        f"- Weighted F1: {metrics['weighted_f1']:.4f}",
        f"- Expected calibration error: {metrics['ece']:.4f}",
        f"- Latency p50 / p95 (ms): {metrics['latency_ms']['p50']:.1f} / {metrics['latency_ms']['p95']:.1f}",
        "",
        "| Class | Support | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for label in metrics["class_order"]:
        row = metrics["per_class"][label]
        lines.append(
            f"| {label} | {row['support']} | {row['precision']:.4f} | {row['recall']:.4f} | {row['f1']:.4f} |"
        )
    (args.output_dir / "metrics.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote evaluation results to {args.output_dir}")


if __name__ == "__main__":
    main()
