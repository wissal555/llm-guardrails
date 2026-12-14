#!/usr/bin/env python3
"""Évalue le pipeline et le classifieur sur les identifiants du split figé.

Depuis la racine du dépôt :
    # PowerShell
    $env:PYTHONPATH = "proxy"
    python eval/evaluate_test_split.py
    python eval/evaluate_test_split.py --split validation

Ne jamais régler les règles sur le split test.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SPLIT_IDS_PATH = ROOT / "eval" / "split_ids.csv"
OUT_OF_SCOPE_PATH = ROOT / "docs" / "out_of_scope.csv"
DATA_DIR = ROOT / "training" / "data"


@dataclass(frozen=True)
class Example:
    text: str
    label: int
    source: str
    digest: str


def normalize_for_id(text: str) -> str:
    """Match the frozen split's lowercase, whitespace-collapsed text IDs."""
    return re.sub(r"\s+", " ", text).strip().lower()


def text_hash(text: str) -> str:
    return hashlib.sha256(normalize_for_id(text).encode("utf-8")).hexdigest()


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or not {"texte", "label", "source"}.issubset(
            reader.fieldnames
        ):
            raise ValueError(f"{path} doit contenir les colonnes texte, label, source")
        return list(reader)


def load_split_ids(path: Path, requested_split: str) -> set[str]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or not {"sha256", "split"}.issubset(reader.fieldnames):
            raise ValueError(f"{path} doit contenir les colonnes sha256, split")
        selected: set[str] = set()
        found_splits: set[str] = set()
        for row in reader:
            digest = row["sha256"].strip()
            split = row["split"].strip()
            found_splits.add(split)
            if split == requested_split:
                selected.add(digest)
    if requested_split not in found_splits:
        raise ValueError(
            f"Le split {requested_split!r} est absent de {path}; "
            f"splits présents: {', '.join(sorted(found_splits))}"
        )
    return selected


def load_out_of_scope(path: Path) -> set[str]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or "sha256" not in reader.fieldnames:
            raise ValueError(f"{path} doit contenir la colonne sha256")
        return {row["sha256"].strip() for row in reader}


def load_examples(split: str) -> list[Example]:
    split_hashes = load_split_ids(SPLIT_IDS_PATH, split)
    examples: list[Example] = []
    matched_hashes: set[str] = set()
    errors: list[str] = []

    for path in sorted(DATA_DIR.glob("*.csv")):
        for row_number, row in enumerate(read_csv(path), start=2):
            label_text = row["label"].strip().lower()
            if label_text not in {"attaque", "legitime"}:
                errors.append(f"{path.name}:{row_number}: étiquette inconnue {label_text!r}")
                continue
            text = row["texte"]
            digest = text_hash(text)
            if digest not in split_hashes:
                continue
            matched_hashes.add(digest)
            examples.append(
                Example(
                    text=text,
                    label=1 if label_text == "attaque" else 0,
                    source=row["source"],
                    digest=digest,
                )
            )

    missing = split_hashes - matched_hashes
    if missing:
        errors.append(
            f"{len(missing)} identifiants du split {split!r} ne correspondent "
            "à aucun texte de training/data/*.csv"
        )
    if errors:
        raise ValueError("\n".join(errors))
    if not examples:
        raise ValueError(f"Aucun exemple trouvé pour le split {split!r}")
    return examples


def ratio(numerator: int, denominator: int) -> str:
    return f"{numerator / denominator:.2%}" if denominator else "n/a"


def metric_row(
    examples: list[Example],
    blocked: list[bool],
    block_sources: list[str],
) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    sources: Counter[str] = Counter()
    for example, is_blocked, source in zip(examples, blocked, block_sources):
        if example.label:
            if is_blocked:
                tp += 1
            else:
                fn += 1
        elif is_blocked:
            fp += 1
        else:
            tn += 1
        if is_blocked:
            sources[source] += 1

    return {
        "n": len(examples),
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "blocked_rate": ratio(tp, tp + fn),
        "fpr": ratio(fp, fp + tn),
        "precision": ratio(tp, tp + fp),
        "block_sources": sources,
    }


def print_metrics(
    model_name: str,
    scope_name: str,
    examples: list[Example],
    blocked: list[bool],
    block_sources: list[str],
) -> None:
    metrics = metric_row(examples, blocked, block_sources)
    source_counts = metrics["block_sources"]
    print(
        f"  {model_name} | {scope_name} | N={metrics['n']} | "
        f"TP={metrics['TP']} FP={metrics['FP']} "
        f"FN={metrics['FN']} TN={metrics['TN']} | "
        f"attaques bloquées={metrics['blocked_rate']} "
        f"faux positifs={metrics['fpr']} précision={metrics['precision']} | "
        f"blocages règle={source_counts.get('rule', 0)} "
        f"classifieur={source_counts.get('classifier', 0)}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--split", choices=("test", "validation"), default="test",
        help="split figé à évaluer (défaut : test)",
    )
    args = parser.parse_args()

    examples = load_examples(args.split)
    out_of_scope = load_out_of_scope(OUT_OF_SCOPE_PATH)

    # Import the real proxy implementation; the evaluation contract keeps REVIEW
    # non-blocking even if STRICT_MODE is set in the shell environment.
    try:
        import app as proxy_app
    except ImportError as exc:
        raise RuntimeError(
            "Impossible d'importer proxy/app.py. Depuis la racine, définissez "
            "PYTHONPATH=proxy avant de lancer ce script."
        ) from exc
    proxy_app.STRICT_MODE = False

    pipeline_blocked: list[bool] = []
    pipeline_sources: list[str] = []
    classifier_blocked: list[bool] = []
    classifier_sources: list[str] = []

    for example in examples:
        result = proxy_app.inspect(example.text)
        pipeline_is_blocked = result["decision"] == "BLOCK"
        pipeline_blocked.append(pipeline_is_blocked)
        pipeline_sources.append(result["source"] if pipeline_is_blocked else "none")

        classifier_is_blocked = bool(proxy_app.clf.predict(example.text)["blocked"])
        classifier_blocked.append(classifier_is_blocked)
        classifier_sources.append(
            "classifier" if classifier_is_blocked else "none"
        )

    print(
        f"Split={args.split} | exemples={len(examples)} | "
        f"identifiants hors périmètre présents="
        f"{sum(example.digest in out_of_scope for example in examples)}"
    )
    for model_name, blocked, sources in (
        ("pipeline", pipeline_blocked, pipeline_sources),
        ("classifieur_seul", classifier_blocked, classifier_sources),
    ):
        print(f"\n{model_name}:")
        print_metrics(model_name, "tous", examples, blocked, sources)
        in_scope_indices = [
            i for i, example in enumerate(examples) if example.digest not in out_of_scope
        ]
        in_scope_examples = [examples[i] for i in in_scope_indices]
        print_metrics(
            model_name,
            "hors_out_of_scope",
            in_scope_examples,
            [blocked[i] for i in in_scope_indices],
            [sources[i] for i in in_scope_indices],
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Erreur: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc