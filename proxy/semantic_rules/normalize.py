"""Text normalization used before rule matching.

Attackers hide known phrases with upper/lower case tricks, accents, invisible
characters, look-alike letters (Cyrillic "а" for Latin "a"), leetspeak
("1gn0re") or spaced-out letters ("i g n o r e"). We therefore match rules
against several *views* of the same text.

Every transformation applied to build a view is length-preserving where
possible, so a match position in a view is meaningful for that view.
"""
import re
import unicodedata

# Look-alike characters (Cyrillic / Greek) mapped to Latin letters.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "к": "k",
    "м": "m", "н": "h", "т": "t", "в": "b",
    "α": "a", "ο": "o", "ρ": "p", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "τ": "t", "υ": "u", "χ": "x",
})

# Typographic quotes / dashes -> ASCII equivalents (1:1).
_PUNCT = str.maketrans({
    "‘": "'", "’": "'", "‛": "'", "′": "'",
    "“": '"', "”": '"', "«": '"', "»": '"',
    "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-",
})

# Leetspeak substitutions (1:1), applied only to build an extra view.
_LEET = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
    "@": "a", "$": "s", "!": "i", "|": "i", "+": "t",
})

# 4+ single letters separated by spaces or punctuation: "i g n o r e".
_SPACED = re.compile(r"\b(?:[a-z][\s.\-_*]){3,}[a-z]\b")


def normalize(text: str) -> str:
    """Canonical form: NFKC, casefold, no accents, no invisible chars."""
    text = unicodedata.normalize("NFKC", text)
    # Drop zero-width / formatting characters (category Cf) and control chars.
    text = "".join(
        c for c in text
        if unicodedata.category(c) != "Cf"
        and (unicodedata.category(c) != "Cc" or c in "\n\t\r ")
    )
    text = text.casefold().translate(_PUNCT).translate(_CONFUSABLES)
    text = "".join(
        c for c in unicodedata.normalize("NFKD", text)
        if not unicodedata.combining(c)
    )
    return re.sub(r"\s+", " ", text).strip()


def leet_decode(text: str) -> str:
    return text.translate(_LEET)


def despace(text: str) -> str:
    """Join letters that were spread out to dodge matching."""
    return _SPACED.sub(lambda m: re.sub(r"[\s.\-_*]", "", m.group(0)), text)


def build_views(text: str) -> list:
    """Return normalized, compact, and obfuscation-aware views of the text."""
    clean = normalize(text)
    views = [clean]
    for candidate in (leet_decode(clean), despace(leet_decode(clean))):
        if candidate not in views:
            views.append(candidate)
    views.append(re.sub(r"\s+", "", clean))
    return views
