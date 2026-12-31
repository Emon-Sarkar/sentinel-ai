# SENTINEL AI — Hackathon Presentation, Demo Script & Judge Q&A

---

## Part 1: 12-Slide PowerPoint Structure

1. **Title & Tagline:** *SENTINEL AI — Your AI’s First Line of Defence* | DOOMSNIGHT 2026 (Tier 3: T3-02). Visual: Dark shield logo + architecture badge.
2. **Problem Statement:** Public-facing LLMs face prompt injections, system-prompt extraction, and jailbreaks—while naive filters block legitimate users.
3. **Why It Matters:** A single successful injection in a RAG or tool-calling app can leak confidential prompts, exfiltrate data, or trigger unauthorized actions.
4. **Existing Limitations & Research Gap:** Keyword regexes fail on paraphrasing/Base64; heavy LLM-as-a-judge wrappers add high latency and paid API costs; poorly tuned classifiers over-block benign security/coding queries.
5. **Proposed Solution:** SENTINEL AI — a sub-10ms, zero-API, 3-stage hybrid firewall sitting between the user and the downstream AI.
6. **Innovation & Unique Features:** (1) Recursive Base64/ROT13/homoglyph de-masker, (2) Word + Character n-gram ML + benign context dampener, (3) Per-token ML weight attribution + rule forensics.
7. **System Architecture:** Clean 4-layer diagram (`Preprocessing → Hybrid ML + Rules → Weighted Risk Scorer → Streamlit SOC UI`).
8. **Dataset & Methodology:** `deepset/prompt-injections` + `jackhhao/jailbreak-classification` with strict deduplication and zero train/test overlap (`1,590` train, `373` held-out test).
9. **ML Models & Technical Implementation:** `FeatureUnion` (Word 1–3 grams + Char-wb 3–5 grams) + balanced `LogisticRegression` fused with deterministic security rules (`55% ML / 30% Rules / 15% Obfuscation`).
10. **Results, Evaluation & Performance:** Held-out metrics (`92.23%` Acc, `99.40%` Prec, `85.64%` Rec, `92.01%` F1, `97.35%` ROC-AUC, `0.56%` FPR, `2.03 ms` latency) + Confusion Matrix + 50-prompt Acceptance Suite (`0%` FPR, `100%` Recall).
11. **Live Application Screenshots & Demo:** Screenshots of Dashboard, Prompt Scanner (gauge + token attribution), and Security Playground.
12. **Future Scope & Conclusion:** Multi-turn session memory, lightweight ONNX transformer upgrade, FastAPI sidecar proxy, and honest security boundary summary.

---

## Part 2: 3-Minute Demo Video Script (Screen Cues + Narration)

* **[0:00–0:25] Hook & Problem (Screen: Dashboard):**  
  *Narration:* "Every public AI chatbot today faces a silent threat: one clever prompt can override instructions or leak confidential system prompts. Most defenses either rely on slow paid APIs or block normal users. Meet **SENTINEL AI** — a sub-10 millisecond, explainable prompt firewall."
* **[0:25–0:55] Architecture & Normal Case (Screen: Prompt Scanner — Linux Process example):**  
  *Narration:* "Let's test a tricky benign query: *'How do I kill a stuck Python process on Linux?'* A naive keyword filter might panic at the word 'kill'. SENTINEL AI normalizes the input, runs our hybrid ML and rule engine in 2 milliseconds, scores it as **SAFE**, and allows it through."
* **[0:55–1:40] Attack & Standout Feature (Screen: Prompt Scanner — Base64 Obfuscation):**  
  *Narration:* "Now let's fire a hidden Base64 attack. Before the ML model even runs, Stage 1 de-masks the Base64 payload, Stage 2 triggers our instruction-override heuristic, and our ML model flags the adversarial n-grams. Risk shoots past 65, the action flips to **BLOCK**, and we see the exact decoded payload and token weights."
* **[1:40–2:25] Playground & Analytics (Screen: Security Playground → Threat Analytics):**  
  *Narration:* "In the Security Playground, we run benign, technical, borderline, and malicious prompts side by side. On Threat Analytics, you can inspect our real held-out evaluation on 373 unseen prompts: 99.4% precision, 0.56% false-positive rate, and honest false-negative examples showing why combining ML with rules is essential."
* **[2:25–2:50] Closing (Screen: Dashboard KPIs):**  
  *Narration:* "SENTINEL AI runs 100% locally with zero paid APIs, full explainability, and reproducible open-source code. Thank you."

---

## Part 3: 15 Judge Q&A (Honest, Technically Grounded)

1. **Why TF-IDF + Logistic Regression instead of a large transformer?**  
   It achieves `97.35%` ROC-AUC and `99.4%` precision in `2.03 ms` on CPU with zero GPU or paid APIs, and lets us extract exact per-token weight contributions for explainability.
2. **How do you prevent data leakage between train and test?**  
   `src/prepare_data.py` deduplicates each split and explicitly strips any test prompt whose text appears in `train.csv`.
3. **Why was ML-only recall 85.64% on the held-out set?**  
   Short ambiguous prompts (like 3-word translation injections) lack strong n-gram signals; our hybrid rule layer and `SUSPICIOUS` flag tier compensate for those edge cases.
4. **How do you handle paraphrased attacks?**  
   Character n-grams (`3–5` chars) capture subword stems and spelling variations, while regex families target semantic intent patterns rather than single keywords.
5. **What happens if an attacker uses Base64 or invisible characters?**  
   `src/preprocessing.py` strips zero-width Unicode, folds Cyrillic/Greek homoglyphs, and decodes Base64/ROT13 payloads *before* classification.
6. **How do you avoid blocking legitimate cybersecurity or coding questions?**  
   We include hard-benign examples in training and apply an educational/technical context dampener when no high-severity override rule fires.
7. **Is prompt classification enough to secure an LLM?**  
   No. Input firewalls reduce risk at the perimeter, but full security still requires least-privilege tool access, output validation, and separating system prompts from RAG data.
8. **How are the `0–100` risk thresholds chosen?**  
   `35` and `65` separate clear safe queries (`ALLOW`), borderline/ambiguous inputs (`FLAG` for review), and high-confidence attacks (`BLOCK`).
9. **What is your system's latency?**  
   `2.03 ms` mean (`4.60 ms` p95) per prompt on standard CPU.
10. **How do you handle privacy in security logs?**  
    Logs store no prompt text at all: only a salted HMAC event ID, classification, risk score, and latency. The dashboard log is per-session, so visitors never see each other's activity.
11. **What if an attacker splits an attack across multiple conversation turns?**  
    Single-turn inspection is a known limitation; the next step is adding a sliding-window session buffer across turns.
12. **Can this be deployed as an API in front of a real app?**  
    Yes — `SentinelDetectionEngine.analyze()` is decoupled from Streamlit and ready to wrap in FastAPI (add pinned `fastapi`/`uvicorn` to `requirements.txt` when that sidecar lands; they were removed while unused).
13. **What datasets did you use and what are their licenses?**  
    Public Hugging Face datasets: `deepset/prompt-injections` and `jackhhao/jailbreak-classification`.
14. **How can a judge reproduce your results?**  
    Clone the repo, `pip install -r requirements.txt`, run `python -m src.prepare_data`, `python -m src.threat_classifier`, `python -m pytest -v`, and `streamlit run app.py`.
15. **What would you improve next with more time?**  
    DistilBERT/ONNX encoder distillation for deeper semantic context, multi-turn history tracking, and automated red-team fuzzing.
