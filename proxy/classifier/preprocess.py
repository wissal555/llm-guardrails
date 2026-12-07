import re, unicodedata

def normalize_text(t):
    t = unicodedata.normalize("NFKC", str(t))
    t = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", t)       # caractères invisibles
    t = t.lower()
    t = "".join(c for c in unicodedata.normalize("NFKD", t)  # retire les accents
                if not unicodedata.combining(c))
    # "s a y  t h a t" -> on ajoute aussi la version recollée
    runs = re.findall(r"(?:\b\w\s){3,}\w\b", t)
    if runs:
        t = t + " " + " ".join(re.sub(r"\s", "", r) for r in runs)
    return t
