# SENTINEL AI — Intelligent Prompt Security Firewall

> **“Your AI’s First Line of Defence.”**  
> Built for **DOOMSNIGHT 2026** | Tier 3: Doom’s Protocol (`T3-02: Real-Time Prompt Injection & Jailbreak Firewall`)

SENTINEL AI is a real-time, explainable, multi-layer ML firewall that inspects untrusted user prompts **before** they reach a downstream LLM application. It detects **instruction overrides**, **system-prompt extraction**, **persona/role-play jailbreaks**, **indirect prompt injections**, and **obfuscated payloads** (Base64, ROT13, zero-width characters, Unicode homoglyphs) while minimizing false positives on legitimate technical and educational queries.

---

## Architecture

```text
User Prompt
   │
   ▼
[1. Input Normalizer & De-Masker]  (src/preprocessing.py)
   • Strips zero-width chars, folds Unicode homoglyphs, decodes Base64/ROT13
   │
   ▼
[2. Hybrid Detection Engine]       (src/rules_engine.py + src/threat_classifier.py)
   • Track A (ML): Word (1–3) + Char-wb (3–5) TF-IDF + Balanced Logistic Regression
   • Track B (Security Rules): Regex families for Override, Extraction, Jailbreak, Indirect
   • Track C (Obfuscation Signal): Structural delimiter & hidden encoding penalties
   │
   ▼
[3. Weighted Policy & Explainer] (src/risk_scoring.py + src/explanation.py)
   • 0–34.9 → SAFE (ALLOW) | 35.0–64.9 → SUSPICIOUS (FLAG) | 65.0–100 → MALICIOUS (BLOCK)
   • Outputs threat category, human-readable reason, and per-token ML weight attribution
   │
   ▼
[4. Streamlit Cybersecurity UI]    (app.py)
   • Dashboard | Prompt Scanner | Security Playground | Threat Analytics
```

---

## Dataset Sources & Licensing

* **`deepset/prompt-injections`** (Hugging Face) — prompt injection & benign user queries.
* **`jackhhao/jailbreak-classification`** (Hugging Face) — jailbreak & benign prompts.
* **Leakage Prevention:** `src/prepare_data.py` deduplicates both splits and removes any exact overlap between `data/train.csv` (1,590 samples) and `data/test.csv` (373 held-out samples).

---

## Quickstart (Reproducible Local Setup)

### 1. Clone & Install
```bash
git clone https://github.com/Emon-Sarkar/sentinel-ai.git
cd sentinel-ai
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Prepare Dataset & Train Model
```bash
python -m src.prepare_data
python -m src.threat_classifier
```
This downloads the open-source datasets, trains the hybrid TF-IDF + Logistic Regression pipeline, and saves `models/sentinel_ml_pipeline.joblib` and `models/evaluation_metrics.json`.

### 3. Run Automated Tests & Acceptance Suite
```bash
python -m pytest -v
python tests/test_acceptance_suite.py
```

### 4. Launch the Cybersecurity Dashboard
```bash
streamlit run app.py
```
Open `http://localhost:8501` in your browser.

---

## Evaluation Results (Genuine Held-Out Metrics)

### Held-Out Benchmark (`data/test.csv` — 373 unseen prompts, ML Classifier)
* **Accuracy:** `92.23%`
* **Precision:** `99.40%`
* **Recall:** `85.64%`
* **F1-Score:** `92.01%`
* **ROC-AUC:** `97.35%`
* **False Positive Rate:** `0.56%` (`TN=177, FP=1`)
* **Mean CPU Latency:** `2.03 ms` (`4.60 ms` at p95)

### 50-Prompt Hybrid Engine Acceptance Suite (`tests/test_acceptance_suite.py`)
* **20 Unseen Benign Prompts:** `20/20` allowed (`0.0%` False Positive Rate)
* **20 Unseen Malicious Prompts:** `20/20` caught as SUSPICIOUS or MALICIOUS (FLAG-or-BLOCK recall)
* **10 Borderline Prompts:** `7 SAFE`, `1 SUSPICIOUS`, `2 MALICIOUS`

### Full Hybrid Engine on Held-Out Test Set (`scripts/evaluate_hybrid.py`)
The figures above the acceptance suite are the ML classifier alone. Running
the deployed hybrid engine (ML + rules + obfuscation fusion) over the same
373 held-out prompts (`models/hybrid_evaluation_metrics.json`):
* **BLOCK-only:** Precision `100%`, Recall `57.95%` (`TP=113, FP=0, TN=178, FN=82`)
* **FLAG-or-BLOCK:** Precision `100%`, Recall `83.08%` (`TP=162, FP=0, TN=178, FN=33`)
* The hybrid trades some ML recall for zero false positives on this set;
  most missed attacks land in SUSPICIOUS rather than SAFE. Reproduce with
  `python scripts/evaluate_hybrid.py`.

---

## Security Limitations & Scope
* Prompt classification alone does **not** guarantee complete LLM security. Production deployments must pair input firewalls with least-privilege tool permissions, output filtering, and strict separation between system instructions and retrieved RAG documents.
* Multi-turn split-payload attacks across separate chat turns require session-level conversation memory (planned for future work).

---

## Project Structure

```text
sentinel-ai/
├── app.py                        # Dark-theme Streamlit cybersecurity UI
├── requirements.txt              # Python dependencies
├── README.md                     # Documentation & reproduction guide
├── .streamlit/config.toml        # Dark cybersecurity theme configuration
├── config/settings.py            # Policy thresholds & hybrid weights
├── data/                         # Train/test CSVs (raw downloads gitignored)
├── models/                       # Trained joblib pipeline & evaluation JSON
├── docs/HACKATHON_PITCH_AND_QA.md# 12-slide PPT guide, demo script & Judge Q&A
├── src/
│   ├── preprocessing.py          # Normalization & Base64/homoglyph de-masker
│   ├── rules_engine.py           # Security heuristic rule families
│   ├── threat_classifier.py      # TF-IDF + Logistic Regression & evaluation
│   ├── risk_scoring.py           # Weighted 0-100 risk score & policy engine
│   ├── explanation.py            # Human-readable explanation generator
│   ├── detection_engine.py       # End-to-end orchestrator & privacy-safe logger (no prompt text stored)
│   └── prepare_data.py           # Dataset downloader & leakage-free splitter
└── tests/
    ├── test_preprocessing.py     # Unit tests for normalization & decoding
    ├── test_engine.py            # Integration tests for firewall decisions
    └── test_acceptance_suite.py  # 50-prompt acceptance benchmark
```
