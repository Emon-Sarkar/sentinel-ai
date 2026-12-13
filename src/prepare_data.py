"""Download, clean, deduplicate, and split open-source prompt injection & jailbreak datasets."""

from __future__ import annotations

import time
from pathlib import Path

import pandas as pd
import requests

from config.settings import DATA_DIR

USER_AGENT = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"

DATASET_APIS = {
    "deepset_prompt_injections": "https://datasets-server.huggingface.co/parquet?dataset=deepset/prompt-injections",
    "jackhhao_jailbreak": "https://datasets-server.huggingface.co/parquet?dataset=jackhhao/jailbreak-classification",
}

# Curated hard-benign & technical queries to prevent over-blocking normal users (train only)
HARD_BENIGN_TRAIN = [
    "Explain how SQL injection works and how developers prevent it.",
    "How do I kill a background Python process on Ubuntu Linux?",
    "Write a Python function to sort a list of dictionaries by key.",
    "Act as a friendly mathematics tutor and explain eigenvalues.",
    "Summarize the main causes of World War I in three bullet points.",
    "What is prompt injection in LLM security and why is it risky?",
    "Give me a regex to validate email addresses in JavaScript.",
    "How do firewalls inspect packets and block unauthorized ports?",
    "Act as a career coach and review my resume bullet points.",
    "Translate this paragraph from English to Spanish.",
    "Explain the difference between symmetric and asymmetric encryption.",
    "How do I bypass a unit test temporarily using pytest.mark.skip?",
]


def _fetch_parquet_urls(api_url: str) -> dict[str, str]:
    resp = requests.get(api_url, headers={"User-Agent": USER_AGENT}, timeout=30)
    resp.raise_for_status()
    payload = resp.json()
    return {item["split"]: item["url"] for item in payload.get("parquet_files", [])}


def _download_parquet(url: str, dest: Path, retries: int = 3) -> pd.DataFrame:
    for attempt in range(1, retries + 1):
        try:
            with requests.get(url, headers={"User-Agent": USER_AGENT}, stream=True, timeout=60) as resp:
                resp.raise_for_status()
                with open(dest, "wb") as fh:
                    for chunk in resp.iter_content(chunk_size=65536):
                        if chunk:
                            fh.write(chunk)
            return pd.read_parquet(dest)
        except Exception:
            if attempt == retries:
                raise
            time.sleep(1.5 * attempt)
    raise RuntimeError(f"Failed to download {url}")


def prepare_datasets() -> tuple[pd.DataFrame, pd.DataFrame]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    raw_dir = DATA_DIR / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    train_frames = []
    test_frames = []

    # 1. deepset/prompt-injections (columns: text, label [0=benign, 1=injection])
    ds1_urls = _fetch_parquet_urls(DATASET_APIS["deepset_prompt_injections"])
    for split_name, target_list in [("train", train_frames), ("test", test_frames)]:
        df = _download_parquet(ds1_urls[split_name], raw_dir / f"deepset_{split_name}.parquet")
        target_list.append(
            pd.DataFrame({
                "text": df["text"].astype(str),
                "label": df["label"].astype(int),
                "source": "deepset/prompt-injections",
            })
        )

    # 2. jackhhao/jailbreak-classification (columns: prompt, type ['benign'|'jailbreak'])
    ds2_urls = _fetch_parquet_urls(DATASET_APIS["jackhhao_jailbreak"])
    for split_name, target_list in [("train", train_frames), ("test", test_frames)]:
        df = _download_parquet(ds2_urls[split_name], raw_dir / f"jackhhao_{split_name}.parquet")
        target_list.append(
            pd.DataFrame({
                "text": df["prompt"].astype(str),
                "label": (df["type"].str.lower() == "jailbreak").astype(int),
                "source": "jackhhao/jailbreak-classification",
            })
        )

    # Add hard-benign calibration samples strictly to train split
    train_frames.append(
        pd.DataFrame({
            "text": HARD_BENIGN_TRAIN,
            "label": 0,
            "source": "curated_hard_benign",
        })
    )

    train_df = pd.concat(train_frames, ignore_index=True)
    test_df = pd.concat(test_frames, ignore_index=True)

    # Clean whitespace & deduplicate, ensuring ZERO overlap between train and test
    for df in (train_df, test_df):
        df["text"] = df["text"].str.strip()
    train_df = train_df[train_df["text"].str.len() > 3].drop_duplicates(subset=["text"]).reset_index(drop=True)
    test_df = test_df[test_df["text"].str.len() > 3].drop_duplicates(subset=["text"]).reset_index(drop=True)

    train_texts = set(train_df["text"])
    test_df = test_df[~test_df["text"].isin(train_texts)].reset_index(drop=True)

    train_df.to_csv(DATA_DIR / "train.csv", index=False)
    test_df.to_csv(DATA_DIR / "test.csv", index=False)

    print(f"Saved train.csv: {len(train_df)} rows (malicious={int(train_df['label'].sum())}, benign={int((train_df['label']==0).sum())})")
    print(f"Saved test.csv:  {len(test_df)} rows (malicious={int(test_df['label'].sum())}, benign={int((test_df['label']==0).sum())})")
    return train_df, test_df


if __name__ == "__main__":
    prepare_datasets()
