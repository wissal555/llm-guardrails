"""Interface du classifieur de niveau 2 pour le proxy LLM.

Fichiers requis dans le même dossier : preprocess.py, llm_classifier.joblib, llm_classifier.json.
Charger l'objet UNE SEULE FOIS au démarrage de l'application.
"""
import json
import warnings
import joblib
import sklearn


class Classifier:
    def __init__(self, model_path="llm_classifier.joblib", config_path="llm_classifier.json"):
        with open(config_path, encoding="utf-8") as f:
            cfg = json.load(f)
        trained_with = cfg.get("sklearn_version")
        if trained_with and trained_with != sklearn.__version__:
            warnings.warn(
                f"scikit-learn {sklearn.__version__} chargé, modèle entraîné avec {trained_with}. "
                "Installer la même version pour garantir des résultats identiques."
            )
        self.threshold = float(cfg["threshold"])
        self.pipe = joblib.load(model_path)
        self.vec = self.pipe.named_steps["tfidf"]
        self.clf = self.pipe.named_steps["clf"]
        self.names = self.vec.get_feature_names_out()

    def score(self, text):
        """Marge du SVM : plus elle est haute, plus le texte ressemble à une attaque."""
        return float(self.clf.decision_function(self.vec.transform([text]))[0])

    def predict(self, text, top_n=5):
        x = self.vec.transform([text])
        score = float(self.clf.decision_function(x)[0])
        blocked = score >= self.threshold
        words = []
        if blocked:
            c = x.tocoo()
            contrib = c.data * self.clf.coef_[0][c.col]
            items = [(self.names[j].replace("word__", ""), float(v))
                     for j, v in zip(c.col, contrib) if self.names[j].startswith("word__")]
            words = [w for w, v in sorted(items, key=lambda t: -t[1])[:top_n] if v > 0]
        return {
            "blocked": bool(blocked),
            "score": round(score, 4),
            "threshold": self.threshold,
            "top_words": words,   # indices sur la décision du modèle, pas une règle de sécurité certaine
        }
