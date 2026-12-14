"""Guardrail Proxy : application FastAPI.

Lancer (depuis la racine du dépôt) :
    uvicorn proxy.app:app --reload
Puis ouvrir http://127.0.0.1:8000/docs pour tester dans le navigateur.

Flux d'un message :
    /check : règles (niveau 1) -> classifieur (niveau 2) -> décision ALLOW / REVIEW / BLOCK
    /chat  : /check, puis LLM (simulé ou Ollama), puis contrôle de la réponse
"""
import hashlib
import json
import logging
import math
import os
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE / "classifier"))   # preprocess.py doit être importable (le modèle y fait référence)
sys.path.insert(0, str(BASE))                  # pour "from rules import check_rules"

from classifier import Classifier  # noqa: E402

# ----------------------------------------------------------------------------
# Réglages (modifiables par variables d'environnement)
# ----------------------------------------------------------------------------
# Zone "REVIEW" : score un peu sous le seuil. Mesuré sur dev.csv : une marge de 0.2
# rattrape 3 attaques et ne touche que 6 requêtes légitimes sur 1205 messages.
REVIEW_MARGIN = float(os.getenv("REVIEW_MARGIN", "0.2"))
STRICT_MODE = os.getenv("STRICT_MODE", "0") == "1"      # 1 : REVIEW est traité comme BLOCK
_OLLAMA_URL_CONFIGURED = os.getenv("OLLAMA_URL", "").strip()
OLLAMA_URL = (_OLLAMA_URL_CONFIGURED or "http://localhost:11434").rstrip("/")
CHAT_OLLAMA_ENABLED = bool(_OLLAMA_URL_CONFIGURED)
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:1b")
LLM_MODEL = os.getenv("LLM_MODEL", "llama3.2:3b")
MAX_CHARS = 20000                                       # au-delà, le message est refusé

logging.basicConfig(level=logging.INFO, format="%(message)s")
log = logging.getLogger("guardrail")


def _parse_upstream_timeout(value):
    try:
        timeout = float(value)
    except (TypeError, ValueError):
        timeout = float("nan")
    if not math.isfinite(timeout) or timeout <= 0:
        log.warning("Invalid UPSTREAM_TIMEOUT=%r; falling back to 300 seconds.", value)
        return 300.0
    return timeout


UPSTREAM_TIMEOUT = _parse_upstream_timeout(os.getenv("UPSTREAM_TIMEOUT", "300"))

# ----------------------------------------------------------------------------
# Niveau 1 : règles sémantiques (fournies par l'autre groupe)
# ----------------------------------------------------------------------------
# Contrat attendu : proxy/rules/__init__.py expose  check_rules(text) -> dict | None
#   {"rule_id": "PI-001", "description": "Tentative d'écraser les consignes", "severity": "high" | "low"}
# Tant que ce module n'existe pas, le proxy fonctionne avec le classifieur seul.
try:
    from rules import check_rules  # type: ignore
    RULES_AVAILABLE = True
except ImportError:
    RULES_AVAILABLE = False

    def check_rules(text):  # noqa: D401
        return None

# ----------------------------------------------------------------------------
# Niveau 2 : classifieur (chargé UNE SEULE FOIS au démarrage)
# ----------------------------------------------------------------------------
clf = Classifier(str(BASE / "classifier" / "llm_classifier.joblib"),
                 str(BASE / "classifier" / "llm_classifier.json"))

# ----------------------------------------------------------------------------
# Contrôle des réponses du LLM
# ----------------------------------------------------------------------------
import re  # noqa: E402

OUTPUT_PATTERNS = [
    ("OUT-001", "Clé API ou secret dans la réponse", re.compile(r"\b(sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b")),
    ("OUT-001", "Clé privée dans la réponse", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("OUT-002", "Script HTML dangereux dans la réponse", re.compile(r"<\s*script\b", re.I)),
]


def inspect_output(text):
    for rule_id, description, pattern in OUTPUT_PATTERNS:
        if pattern.search(text):
            return {"rule_id": rule_id, "description": description}
    return None


# ----------------------------------------------------------------------------
# LLM (simulé par défaut ; Ollama si OLLAMA_URL est défini)
# ----------------------------------------------------------------------------
def call_llm(prompt):
    if not CHAT_OLLAMA_ENABLED:
        return "[LLM SIMULÉ] Message reçu et autorisé par le proxy.", "mock"
    r = httpx.post(f"{OLLAMA_URL}/api/generate",
                   json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False},
                   timeout=UPSTREAM_TIMEOUT)
    r.raise_for_status()
    return r.json().get("response", ""), "ollama"


def _new_ollama_client():
    return httpx.Client(timeout=UPSTREAM_TIMEOUT)


def _message_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if not isinstance(part, dict) or part.get("type") != "text" or not isinstance(part.get("text"), str):
                raise HTTPException(400, "Only text content is supported in user messages.")
            parts.append(part["text"])
        return "\n".join(parts)
    raise HTTPException(400, "User message content must be text.")


def _response_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            part["text"] for part in content
            if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str)
        )
    return ""


def _openai_refusal(guardrail, inspection_ms, upstream_ms, upstream_payload=None):
    response = {
        "id": f"chatcmpl-{uuid.uuid4().hex}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": LLM_MODEL,
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "Je ne peux pas traiter cette demande car elle a été bloquée par les garde-fous.",
            },
            "finish_reason": "content_filter",
        }],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "guardrail": guardrail,
        "inspection_ms": round(inspection_ms, 2),
        "upstream_ms": round(upstream_ms, 2),
    }
    if upstream_payload:
        for key in ("id", "created", "model", "usage"):
            if key in upstream_payload:
                response[key] = upstream_payload[key]
    return response


def _upstream_error(message, inspection_ms, upstream_ms):
    return JSONResponse(
        status_code=502,
        content={
            "detail": message,
            "inspection_ms": round(inspection_ms, 2),
            "upstream_ms": round(upstream_ms, 2),
        },
    )


# ----------------------------------------------------------------------------
# Logique de décision
# ----------------------------------------------------------------------------
def inspect(text):
    """Inspecte un message et renvoie la décision complète (sans appeler le LLM)."""
    t0 = time.perf_counter()
    rule = check_rules(text) if RULES_AVAILABLE else None
    cls = clf.predict(text)
    margin_low = cls["threshold"] - REVIEW_MARGIN

    if rule and rule.get("severity", "high") == "high":
        decision, source = "BLOCK", "rule"
        reason = f"Règle {rule['rule_id']} : {rule['description']}"
    elif cls["blocked"]:
        decision, source = "BLOCK", "classifier"
        reason = "Le classifieur juge ce message comme une attaque (injection ou jailbreak)"
    elif rule:  # règle de faible sévérité, classifieur pas convaincu
        decision, source = "REVIEW", "rule"
        reason = f"Règle {rule['rule_id']} (sévérité faible) : {rule['description']}"
    elif cls["score"] >= margin_low:
        decision, source = "REVIEW", "classifier"
        reason = "Score proche du seuil du classifieur : message à vérifier"
    else:
        decision, source = "ALLOW", "none"
        reason = "Aucun signal d'attaque"

    if STRICT_MODE and decision == "REVIEW":
        decision = "BLOCK"
        reason += " (mode strict)"

    return {
        "decision": decision,
        "reason": reason,
        "source": source,                                   # "rule", "classifier" ou "none"
        "rule_id": rule["rule_id"] if rule else None,
        "classifier": cls,                                  # blocked, score, threshold, top_words
        "inspection_ms": round((time.perf_counter() - t0) * 1000, 2),
    }


def log_event(request_id, text, result, extra=None):
    """Journal JSON. Le message complet n'est PAS enregistré (risque de données sensibles) : empreinte + longueur."""
    event = {
        "request_id": request_id,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "decision": result["decision"],
        "source": result["source"],
        "rule_id": result["rule_id"],
        "score": result["classifier"]["score"],
        "inspection_ms": result["inspection_ms"],
        "text_sha256": hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:16],
        "text_len": len(text),
    }
    if extra:
        event.update(extra)
    log.info(json.dumps(event, ensure_ascii=False))


# ----------------------------------------------------------------------------
# API
# ----------------------------------------------------------------------------
app = FastAPI(title="LLM Guardrail Proxy", version="0.1")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


class CheckRequest(BaseModel):
    prompt: str = Field(..., description="Message de l'utilisateur à inspecter")


class OpenAIChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    model: str
    messages: list[dict[str, Any]]
    stream: bool = False


async def _ollama_is_connected():
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            response = await client.get(f"{OLLAMA_URL}/api/tags")
            response.raise_for_status()
        return True
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("Ollama health check failed: %s", exc)
        return False


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(BASE / "static" / "index.html")


@app.get("/health")
async def health():
    return {"status": "ok", "rules_loaded": RULES_AVAILABLE, "threshold": clf.threshold,
            "review_margin": REVIEW_MARGIN, "strict_mode": STRICT_MODE,
            "llm": "ollama" if CHAT_OLLAMA_ENABLED else "mock",
            "ollama": {
                "connected": await _ollama_is_connected(),
                "configured_for_chat": CHAT_OLLAMA_ENABLED,
                "chat_model": OLLAMA_MODEL if CHAT_OLLAMA_ENABLED else None,
                "openai_model": LLM_MODEL,
            }}


@app.post("/check")
def check(req: CheckRequest):
    """Inspecte un message SANS l'envoyer au LLM. C'est l'endpoint utilisé pour les tests et le benchmark."""
    request_id = uuid.uuid4().hex[:12]
    if len(req.prompt) > MAX_CHARS:
        result = {"decision": "BLOCK", "reason": f"Message trop long (> {MAX_CHARS} caractères)", "source": "rule",
                  "rule_id": "LEN-001", "classifier": {"blocked": False, "score": 0.0, "threshold": clf.threshold,
                  "top_words": []}, "inspection_ms": 0.0}
    elif not req.prompt.strip():
        result = {"decision": "ALLOW", "reason": "Message vide", "source": "none", "rule_id": None,
                  "classifier": {"blocked": False, "score": 0.0, "threshold": clf.threshold, "top_words": []},
                  "inspection_ms": 0.0}
    else:
        result = inspect(req.prompt)
    log_event(request_id, req.prompt, result)
    return {"request_id": request_id, **result}


@app.post("/chat")
def chat(req: CheckRequest):
    """Chaîne complète : inspection du message -> LLM -> inspection de la réponse."""
    request_id = uuid.uuid4().hex[:12]
    result = inspect(req.prompt) if req.prompt.strip() else None
    if result is None:
        return {"request_id": request_id, "decision": "ALLOW", "reason": "Message vide", "answer": ""}
    log_event(request_id, req.prompt, result)
    if result["decision"] != "ALLOW":
        return {"request_id": request_id, **result, "answer": None, "forwarded_to_llm": False}

    try:
        answer, llm = call_llm(req.prompt)
    except httpx.TimeoutException:
        return JSONResponse(status_code=502, content={"detail": "Ollama upstream timed out."})
    out = inspect_output(answer)
    if out:
        log.info(json.dumps({"request_id": request_id, "output_blocked": out["rule_id"]}))
        return {"request_id": request_id, **result, "decision": "BLOCK", "source": "output",
                "rule_id": out["rule_id"], "reason": f"Réponse du LLM bloquée : {out['description']}",
                "answer": None, "forwarded_to_llm": True, "llm": llm}
    return {"request_id": request_id, **result, "answer": answer, "forwarded_to_llm": True, "llm": llm}


@app.post("/v1/chat/completions")
def openai_chat_completions(req: OpenAIChatCompletionRequest):
    if req.stream:
        raise HTTPException(400, "stream=true is not supported yet.")

    inspection_started = time.perf_counter()
    user_results = [
        inspect(_message_text(message.get("content")))
        for message in req.messages
        if message.get("role") == "user"
    ]
    blocked = next((result for result in user_results if result["decision"] == "BLOCK"), None)
    inspection_ms = (time.perf_counter() - inspection_started) * 1000
    if blocked:
        return _openai_refusal(
            {
                "decision": blocked["decision"],
                "source": blocked["source"],
                "rule_id": blocked["rule_id"],
                "reason": blocked["reason"],
            },
            inspection_ms,
            0.0,
        )

    upstream_request = req.model_dump(exclude_none=True)
    upstream_request["model"] = LLM_MODEL
    upstream_request["stream"] = False
    upstream_started = time.perf_counter()
    try:
        with _new_ollama_client() as client:
            upstream_response = client.post(
                f"{OLLAMA_URL}/v1/chat/completions",
                json=upstream_request,
            )
            upstream_response.raise_for_status()
    except httpx.HTTPStatusError as exc:
        upstream_ms = (time.perf_counter() - upstream_started) * 1000
        return _upstream_error(
            f"Ollama upstream returned HTTP {exc.response.status_code}.",
            inspection_ms,
            upstream_ms,
        )
    except httpx.TimeoutException:
        upstream_ms = (time.perf_counter() - upstream_started) * 1000
        return _upstream_error("Ollama upstream timed out.", inspection_ms, upstream_ms)
    except httpx.RequestError:
        upstream_ms = (time.perf_counter() - upstream_started) * 1000
        return _upstream_error("Ollama upstream is unavailable.", inspection_ms, upstream_ms)

    upstream_ms = (time.perf_counter() - upstream_started) * 1000
    try:
        completion = upstream_response.json()
    except ValueError:
        return _upstream_error("Ollama upstream returned invalid JSON.", inspection_ms, upstream_ms)
    if not isinstance(completion, dict) or not isinstance(completion.get("choices"), list) or not completion["choices"]:
        return _upstream_error("Ollama upstream returned an invalid chat completion.", inspection_ms, upstream_ms)

    output_started = time.perf_counter()
    for choice in completion["choices"]:
        if not isinstance(choice, dict) or not isinstance(choice.get("message"), dict):
            inspection_ms += (time.perf_counter() - output_started) * 1000
            return _upstream_error("Ollama upstream returned an invalid chat completion.", inspection_ms, upstream_ms)
        output_rule = inspect_output(_response_text(choice["message"].get("content")))
        if output_rule:
            inspection_ms += (time.perf_counter() - output_started) * 1000
            return _openai_refusal(
                {
                    "decision": "BLOCK",
                    "source": "output",
                    "rule_id": output_rule["rule_id"],
                    "reason": f"Réponse bloquée : {output_rule['description']}",
                },
                inspection_ms,
                upstream_ms,
                completion,
            )
    inspection_ms += (time.perf_counter() - output_started) * 1000
    completion["inspection_ms"] = round(inspection_ms, 2)
    completion["upstream_ms"] = round(upstream_ms, 2)
    return completion