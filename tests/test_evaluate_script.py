import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("evaluate_model", ROOT / "scripts" / "evaluate_model.py")
evaluate_model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluate_model)


def test_compute_metrics_returns_confusion_matrix_and_scores():
    classes = ["a", "b"]
    metrics = evaluate_model.compute_metrics(
        true_labels=["a", "a", "b", "b"],
        pred_labels=["a", "b", "b", "b"],
        confidences=[0.9, 0.6, 0.8, 0.5],
        class_names=classes,
    )
    assert metrics["accuracy"] == 0.75
    assert metrics["confusion_matrix"] == [[1, 1], [0, 2]]
    assert metrics["per_class"]["a"]["precision"] == 1.0
    assert round(metrics["per_class"]["a"]["recall"], 4) == 0.5
    assert round(metrics["per_class"]["b"]["recall"], 4) == 1.0
    assert 0.0 <= metrics["ece"] <= 1.0


def test_compute_metrics_handles_missing_predictions():
    metrics = evaluate_model.compute_metrics(
        true_labels=["a"],
        pred_labels=["a"],
        confidences=[1.0],
        class_names=["a", "b"],
    )
    assert metrics["per_class"]["b"]["support"] == 0
    assert metrics["per_class"]["b"]["precision"] == 0.0
