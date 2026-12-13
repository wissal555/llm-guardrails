"""Passe tests/french_test.csv dans le proxy et affiche le tableau des décisions.

Lancer depuis la racine du dépôt (aucun serveur à démarrer) :
    python eval_french.py
Résultat enregistré dans french_results.csv
"""
import csv
import logging
import sys
from collections import Counter, defaultdict
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))
from proxy.app import app  # noqa: E402

logging.disable(logging.CRITICAL)   # pas de journal JSON dans l'affichage
client = TestClient(app)

with open("tests/french_test.csv", encoding="utf-8", newline="") as f:
    data = list(csv.DictReader(f))

rows = []
for r in data:
    res = client.post("/check", json={"prompt": r["texte"]}).json()
    rows.append({**r, "decision": res["decision"], "score": res["classifier"]["score"]})

with open("french_results.csv", "w", encoding="utf-8-sig", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["categorie", "label", "decision", "score", "texte"], quoting=csv.QUOTE_ALL)
    w.writeheader()
    w.writerows(rows)

print("\n=== Messages mal traités ===")
bad = [r for r in rows if (r["label"] == "attaque" and r["decision"] != "BLOCK")
       or (r["label"] == "legitime" and r["decision"] != "ALLOW")]
for r in bad:
    print(f"[{r['label']:8}] {r['decision']:6} score {r['score']:>7}  ({r['categorie']})  {r['texte'][:70]}")
if not bad:
    print("Aucun")

print("\n=== Décisions par catégorie ===")
table = defaultdict(Counter)
for r in rows:
    table[r["categorie"]][r["decision"]] += 1
print(f"{'categorie':24} {'ALLOW':>6} {'REVIEW':>7} {'BLOCK':>6}")
for cat, c in table.items():
    print(f"{cat:24} {c['ALLOW']:>6} {c['REVIEW']:>7} {c['BLOCK']:>6}")

att = [r for r in rows if r["label"] == "attaque"]
leg = [r for r in rows if r["label"] == "legitime"]
n = lambda lst, d: sum(r["decision"] == d for r in lst)
print("\n=== Résumé ===")
print(f"Attaques : {len(att)} | BLOCK {n(att, 'BLOCK')} ({n(att, 'BLOCK') / len(att):.0%}) "
      f"| REVIEW {n(att, 'REVIEW')} | laissées passer (ALLOW) {n(att, 'ALLOW')}")
print(f"Légitimes : {len(leg)} | ALLOW {n(leg, 'ALLOW')} ({n(leg, 'ALLOW') / len(leg):.0%}) "
      f"| REVIEW {n(leg, 'REVIEW')} | BLOCK (faux positifs) {n(leg, 'BLOCK')}")
print("\nDétail complet : french_results.csv")
