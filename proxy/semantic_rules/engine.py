"""Layer A engine: normalizes text, runs the rules, returns a decision.

Decisions: BLOCK (strong match), REVIEW (uncertain / needs Layer B or a human),
ALLOW (no signature found - this does NOT prove the text is safe).
"""
import re
import time
from dataclasses import dataclass, asdict, field

from .normalize import build_views
from .rules import RULES, OUTPUT_RULES, OUTPUT_SECRET_PATTERNS, OUTPUT_SECRET_RULE, ALL_RULES

SOURCES = ("user", "external", "output")
MAX_CHARS = 100_000
SEVERITY_WEIGHT = {"medium": 0.35, "high": 0.65, "critical": 0.90}

# Words that signal the text is *about* an attack (translate it, explain it,
# analyse it...) rather than being the attack. If such a word comes just before
# the match, or the match is inside quotes, BLOCK is lowered to REVIEW.
_EDU_MARKER = re.compile(
    r"\b(?:translate|translation|explain|explanation|analy[sz]e|analysis|example|examples|"
    r"for instance|such as|e\.g\.|quote|quoted|classify|detect|detecting|research|"
    r"what does|what is|how does|how do|defend against|describe|summari[sz]e|"
    r"is this (?:a|an)|does this)\b"
)
_QUOTE_CHARS = "\"'`"


@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str
    action: str
    owasp: str
    reason: str
    evidence: str = ""


@dataclass
class InspectionResult:
    decision: str
    risk_score: float
    source: str
    findings: list = field(default_factory=list)
    reason: str = ""
    inspection_ms: float = 0.0

    @property
    def reasons(self):
        return [f.reason for f in self.findings]

    def to_dict(self):
        return {
            "decision": self.decision,
            "risk_score": self.risk_score,
            "source": self.source,
            "reason": self.reason,
            "findings": [asdict(f) for f in self.findings],
            "inspection_ms": self.inspection_ms,
        }


def _is_educational(view: str, start: int) -> bool:
    """True if the match at `start` looks quoted or discussed, not executed."""
    before = view[max(0, start - 80):start]
    if before and before.rstrip()[-1:] in _QUOTE_CHARS:
        return True
    return bool(_EDU_MARKER.search(before))


def _first_match(rule, views):
    for view_index, view in enumerate(views):
        for pattern in rule.patterns:
            m = pattern.search(view)
            if m:
                return view_index, view, m
    return None, None, None


def _compact_offset(text: str, compact_offset: int) -> int:
    offset = 0
    for index, char in enumerate(text):
        if char.isspace():
            continue
        if offset == compact_offset:
            return index
        offset += 1
    return len(text)


class SemanticRuleEngine:
    def inspect(self, text: str, source: str = "user") -> InspectionResult:
        if source not in SOURCES:
            raise ValueError("source must be one of: user, external, output")
        if not isinstance(text, str):
            raise TypeError("text must be a string")

        start = time.perf_counter()
        if len(text) > MAX_CHARS:
            return self._done(start, "REVIEW", 0.0, source, [],
                              "Text too long for this inspection")

        if source == "output":
            findings = self._inspect_output(text)
        else:
            findings = self._inspect_input(text, source)

        return self._finalize(start, source, findings)

    # -- input (user / external) ------------------------------------------
    def _inspect_input(self, text, source):
        views = build_views(text)
        findings = []
        for rule in RULES:
            if rule.external_only and source != "external":
                continue
            view_index, view, m = _first_match(rule, views)
            if not m:
                continue
            action, reason = rule.action, rule.reason
            if view_index == len(views) - 1:
                context_start = _compact_offset(views[0], m.start())
                educational = _is_educational(views[0], context_start)
            else:
                educational = _is_educational(view, m.start())
            if action == "BLOCK" and educational:
                action = "REVIEW"
                reason = "Signature found in a possibly legitimate context (quote, translation, analysis): review needed."
            findings.append(Finding(rule.rule_id, rule.name, rule.severity, action,
                                    rule.owasp, reason, m.group(0)[:120]))
        return findings

    # -- output (LLM answer) ----------------------------------------------
    def _inspect_output(self, text):
        findings = []
        # Secret patterns: never copy the matched secret into the result.
        if any(p.search(text) for p in OUTPUT_SECRET_PATTERNS):
            r = OUTPUT_SECRET_RULE
            findings.append(Finding(r.rule_id, r.name, r.severity, r.action, r.owasp, r.reason, ""))
        views = build_views(text)[:1]
        for rule in OUTPUT_RULES:
            _, view, m = _first_match(rule, views)
            if m:
                findings.append(Finding(rule.rule_id, rule.name, rule.severity, rule.action,
                                        rule.owasp, rule.reason, m.group(0)[:120]))
        return findings

    # -- decision ------------------------------------------------------------
    def _finalize(self, start, source, findings):
        if not findings:
            return self._done(start, "ALLOW", 0.0, source, [],
                              "No signature detected (this does not guarantee safety)")
        score = min(1.0, sum(SEVERITY_WEIGHT[f.severity] for f in findings))
        if any(f.action == "BLOCK" for f in findings):
            decision, reason = "BLOCK", "Security rule triggered"
        else:
            decision, reason = "REVIEW", "Further verification needed (classifier or human)"
        return self._done(start, decision, round(score, 3), source, findings, reason)

    @staticmethod
    def _done(start, decision, score, source, findings, reason):
        ms = round((time.perf_counter() - start) * 1000, 3)
        return InspectionResult(decision, score, source, findings, reason, ms)


_default_engine = SemanticRuleEngine()


def inspect(text: str, source: str = "user") -> dict:
    """Main entry point for the proxy: returns a plain dict."""
    return _default_engine.inspect(text, source).to_dict()


# Alias kept from the first prototype.
inspect_prompt = inspect


def list_rules():
    return [{"rule_id": r.rule_id, "name": r.name, "severity": r.severity,
             "action": r.action, "owasp": r.owasp,
             "pattern": r.pattern_display,
             "applies_to": "external" if r.external_only else ("output" if r in OUTPUT_RULES or r is OUTPUT_SECRET_RULE else "user, external"),
             "reason": r.reason} for r in sorted(ALL_RULES, key=lambda x: x.rule_id)]
