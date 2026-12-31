# Model Card — sentinel_ml_pipeline.joblib

- **Artifact:** `models/sentinel_ml_pipeline.joblib` (joblib/pickle)
- **SHA-256:** `7a06f36c23c07591ef1c2e2fbb51ae0e18519cebf8bce2e6ce41fa5c023b9187`
- **Pipeline:** FeatureUnion of word TF-IDF (1–3 grams, 15k features) and
  char-wb TF-IDF (3–5 grams, 20k features) → balanced Logistic Regression
  (`C=2.0`, `random_state=42`). See `src/threat_classifier.py:build_pipeline`.
- **Training data:** `data/train.csv` (1,590 samples) derived from
  `deepset/prompt-injections` and `jackhhao/jailbreak-classification`, plus
  hand-written hard-benign examples (train split only). Exact-text overlap
  with `data/test.csv` is removed in `src/prepare_data.py`.
- **Published metrics:** `models/evaluation_metrics.json` covers the **ML
  classifier alone** at a 0.50 threshold on `data/test.csv` (373 samples).
  For the deployed hybrid engine (ML + rules + obfuscation fusion), run
  `python scripts/evaluate_hybrid.py`, which reports BLOCK-only and
  FLAG-or-BLOCK metrics separately and does not overwrite the ML metrics.

## Safety / reproducibility notes

- **Pickle loading executes code.** Only load this artifact if its SHA-256
  matches the value above and you trust its source. Anyone who can swap the
  file gets code execution in every consumer. A non-pickle export (e.g.
  ONNX) is planned future work.
- The committed artifact was trained with **scikit-learn 1.9.1** (recorded
  in the pickle; loading it under 1.10.0 raises `InconsistentVersionWarning`).
  `requirements.txt` pins scikit-learn to 1.9.1 for this reason; loading a
  pickle under a different scikit-learn version may warn, break, or silently
  change behaviour.
  Re-train (`python -m src.threat_classifier`) after dependency bumps and
  update the SHA-256 above.
- The 0–100 risk score produced by `src/risk_scoring.py` is a hand-weighted
  fusion, **not** a statistically calibrated probability.
