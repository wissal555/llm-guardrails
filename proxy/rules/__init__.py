"""Raccord entre le proxy (app.py) et le moteur de règles (semantic_rules).

app.py attend :  check_rules(text) -> None
              ou {"rule_id": ..., "description": ..., "severity": "high" | "low"}
"""
from semantic_rules import inspect


def check_rules(text):
    result = inspect(text, "user")
    findings = result["findings"]
    if not findings:
        # REVIEW sans règle déclenchée : texte trop long pour les règles.
        if result["decision"] == "REVIEW":
            return {"rule_id": "LEN", "description": result["reason"], "severity": "low"}
        return None
    blocking = [f for f in findings if f["action"] == "BLOCK"]
    finding = (blocking or findings)[0]
    return {
        "rule_id": finding["rule_id"],
        "description": finding["name"],
        "severity": "high" if blocking else "low",   # high = bloquer, low = à vérifier
    }
