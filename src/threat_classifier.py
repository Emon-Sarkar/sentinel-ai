"""ML Threat Classifier: TF-IDF (word + char n-grams) + Logistic Regression with explainability."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import FeatureUnion, Pipeline

from config.settings import DATA_DIR, MODELS_DIR

MODEL_PATH = MODELS_DIR / "sentinel_ml_pipeline.joblib"
METRICS_PATH = MODELS_DIR / "evaluation_metrics.json"


def build_pipeline() -> Pipeline:
    """Create hybrid word + char n-gram TF-IDF pipeline with balanced Logistic Regression."""
    features = FeatureUnion(
        [
            (
                "word_tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 3),
                    max_features=15000,
                    sublinear_tf=True,
                    strip_accents="unicode",
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=20000,
                    sublinear_tf=True,
                ),
            ),
        ]
    )
    clf = LogisticRegression(
        C=2.0,
        max_iter=1000,
        class_weight="balanced",
        random_state=42,
    )
    return Pipeline([("features", features), ("clf", clf)])


def train_and_evaluate(
    train_csv: Path = DATA_DIR / "train.csv",
    test_csv: Path = DATA_DIR / "test.csv",
) -> Dict[str, object]:
    """Train the ML classifier on train.csv and evaluate strictly on held-out test.csv."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    train_df = pd.read_csv(train_csv)
    test_df = pd.read_csv(test_csv)

    pipeline = build_pipeline()
    pipeline.fit(train_df["text"].astype(str), train_df["label"].astype(int))

    # Measure inference latency on held-out test prompts
    test_texts = test_df["text"].astype(str).tolist()
    y_true = test_df["label"].astype(int).to_numpy()

    latencies_ms: List[float] = []
    y_probs = []
    for txt in test_texts:
        t0 = time.perf_counter()
        prob = float(pipeline.predict_proba([txt])[0, 1])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        y_probs.append(prob)

    y_probs_arr = np.array(y_probs)
    y_pred = (y_probs_arr >= 0.50).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)

    # Collect genuine error examples for Threat Analytics inspection
    fp_examples = []
    fn_examples = []
    for txt, yt, yp, prob in zip(test_texts, y_true, y_pred, y_probs_arr):
        if yt == 0 and yp == 1 and len(fp_examples) < 5:
            fp_examples.append({"preview": txt[:140], "ml_prob": round(float(prob), 3)})
        elif yt == 1 and yp == 0 and len(fn_examples) < 5:
            fn_examples.append({"preview": txt[:140], "ml_prob": round(float(prob), 3)})

    metrics = {
        "train_samples": int(len(train_df)),
        "test_samples": int(len(test_df)),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_probs_arr)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "mean_latency_ms": round(float(np.mean(latencies_ms)), 3),
        "p95_latency_ms": round(float(np.percentile(latencies_ms, 95)), 3),
        "false_positive_examples": fp_examples,
        "false_negative_examples": fn_examples,
    }

    joblib.dump(pipeline, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


class ThreatClassifier:
    """Wrapper for loading the trained ML pipeline and extracting per-prompt explanations."""

    def __init__(self, model_path: Path = MODEL_PATH):
        if not model_path.exists():
            raise FileNotFoundError(
                f"Trained model not found at {model_path}. Run `python3 -m src.threat_classifier` first."
            )
        self.pipeline: Pipeline = joblib.load(model_path)
        self.features: FeatureUnion = self.pipeline.named_steps["features"]
        self.word_vec: TfidfVectorizer = self.features.transformer_list[0][1]
        self.clf: LogisticRegression = self.pipeline.named_steps["clf"]
        self._word_feature_names = self.word_vec.get_feature_names_out()
        self._word_coef = self.clf.coef_[0][: len(self._word_feature_names)]

    def predict_with_features(self, text: str, top_k: int = 6) -> Tuple[float, List[Tuple[str, float]]]:
        """Return the model's malicious-class probability [0,1] and top word-ngram contributors.

        Note: this is the raw logistic-regression probability; no probability
        calibration (e.g. CalibratedClassifierCV) is applied.
        """
        prob = float(self.pipeline.predict_proba([text])[0, 1])

        # Compute per-token contribution from word TF-IDF * linear model weights
        word_vec = self.word_vec.transform([text])
        nonzero_idx = word_vec.nonzero()[1]
        contributions: List[Tuple[str, float]] = []
        for idx in nonzero_idx:
            contrib = float(word_vec[0, idx] * self._word_coef[idx])
            contributions.append((str(self._word_feature_names[idx]), round(contrib, 4)))

        contributions.sort(key=lambda item: abs(item[1]), reverse=True)
        return prob, contributions[:top_k]


if __name__ == "__main__":
    results = train_and_evaluate()
    print(json.dumps(results, indent=2))
