#!/usr/bin/env python3
"""Mesure l'inspection /check en gardant une session HTTP ouverte."""

from __future__ import annotations

import argparse
import csv
import hashlib
import math
import re
import statistics
import sys
import time
from pathlib import Path

import httpx


ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "training" / "data"
SPLIT_IDS_PATH = ROOT / "eval" / "split_ids.csv"
WARMUP_REQUESTS = 20
MEASURED_REQUESTS = 200


def text_hash(text: str) -> str:
    normalized = re.sub(r"\s+", " ", text).strip().lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def load_test_texts() -> list[str]:
    with (SPLIT_IDS_PATH).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or not {"sha256", "split"}.issubset(reader.fieldnames):
            raise ValueError(f"{SPLIT_IDS_PATH} doit contenir sha256 et split")
        test_hashes = {
            row["sha256"].strip() for row in reader if row["split"].strip() == "test"
        }

    texts: list[str] = []
    matched: set[str] = set()
    for path in sorted(DATA_DIR.glob("*.csv")):
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames or "texte" not in reader.fieldnames:
                raise ValueError(f"{path} doit contenir la colonne texte")
            for row in reader:
                text = row["texte"]
                digest = text_hash(text)
                if digest in test_hashes:
                    texts.append(text)
                    matched.add(digest)
    missing = test_hashes - matched
    if missing:
        raise ValueError(
            f"{len(missing)} identifiants du split test ne correspondent "
            "à aucun texte de training/data/*.csv"
        )
    if not texts:
        raise ValueError("Aucun texte du split test trouvé")
    return texts


def percentile_95(values: list[float]) -> float:
    ordered = sorted(values)
    index = math.ceil(0.95 * len(ordered)) - 1
    return ordered[index]


def endpoint_url(url: str) -> str:
    trimmed = url.rstrip("/")
    return trimmed if trimmed.endswith("/check") else f"{trimmed}/check"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "url",
        nargs="?",
        default="http://127.0.0.1:8000",
        help="URL de base du proxy ou URL complète de /check",
    )
    args = parser.parse_args()
    target = endpoint_url(args.url)
    texts = load_test_texts()

    inspection_ms: list[float] = []
    request_ms: list[float] = []
    total_requests = WARMUP_REQUESTS + MEASURED_REQUESTS
    with httpx.Client() as client:
        for index in range(total_requests):
            text = texts[index % len(texts)]
            started = time.perf_counter()
            response = client.post(target, json={"prompt": text})
            elapsed_ms = (time.perf_counter() - started) * 1000
            response.raise_for_status()
            payload = response.json()
            if "inspection_ms" not in payload:
                raise ValueError("La réponse de /check ne contient pas inspection_ms")
            if index >= WARMUP_REQUESTS:
                inspection_ms.append(float(payload["inspection_ms"]))
                request_ms.append(elapsed_ms)

    print(
        f"URL={target} | échauffement={WARMUP_REQUESTS} | "
        f"mesures={len(inspection_ms)} | textes_test={len(texts)}"
    )
    print(
        f"inspection_ms: moyenne={statistics.mean(inspection_ms):.2f} ms "
        f"p95={percentile_95(inspection_ms):.2f} ms"
    )
    print(
        f"aller-retour HTTP: moyenne={statistics.mean(request_ms):.2f} ms "
        f"p95={percentile_95(request_ms):.2f} ms"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, httpx.HTTPError) as exc:
        print(f"Erreur: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc