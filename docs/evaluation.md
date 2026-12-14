# Évaluation du split réservé

## Méthode

Les textes sont normalisés pour l'identification par conversion en minuscules
et réduction de toute suite d'espaces en un espace, puis hachés avec SHA-256.
Le jeu source a été dédoublonné et les quasi-doublons regroupés par composantes
connexes : TF-IDF de n-grammes de caractères 3–5, similarité cosinus d'au moins
0,90. Le notebook utilise `StratifiedGroupKFold` avec `random_state=42` :
un pli sur sept est réservé au test, puis un pli sur six du reste à la
validation. Les identifiants sont figés dans [`eval/split_ids.csv`](../eval/split_ids.csv)
et ne sont pas recalculés par les scripts.

Le seuil du classifieur reste celui choisi sur la validation pour respecter un
taux de faux positifs maximal de 3 %; le script ne le modifie pas. Les
corrections de labels sont consignées dans
[`docs/label_corrections.csv`](label_corrections.csv). Les exemples d'attaques
directes hors périmètre et leur empreinte figurent dans
[`docs/out_of_scope.csv`](out_of_scope.csv); le tableau « hors périmètre exclu »
retire ces identifiants des métriques, sans changer les étiquettes.
L'exécution de contrôle `--split validation` a mesuré un FPR de 2,78 % pour
le pipeline et le classifieur seul; aucun seuil n'a été ajusté après cette
mesure.

L'évaluation applique le pipeline actuel (règles puis classifieur) et le
classifieur seul aux exemples dont le hash appartient au split demandé.
`BLOCK` compte comme bloqué; `ALLOW` et `REVIEW` comptent comme non bloqués.
Les faux positifs sont des textes étiquetés `legitime` bloqués. La précision
est la précision de la classe attaque. Les scripts lisent les CSV locaux,
`split_ids.csv` et `out_of_scope.csv`; ils ne modifient ni les données, ni les
règles, ni le modèle, ni son seuil.

## Résultats sur le test réservé

Le repère avant corrections, communiqué pour l'évaluation antérieure, était
**93,79 %** d'attaques bloquées et **2,13 %** de faux positifs. Les valeurs
après corrections et règles multilingues ci-dessous sont celles de la sortie
réelle de `eval/evaluate_test_split.py`, exécuté sur le split figé. Les comptes
TP/FP/FN/TN sont également recopiés de cette sortie.

| Évaluateur | Périmètre | TP | FP | FN | TN | Attaques bloquées | Faux positifs | Précision attaque | Blocages règle / classifieur |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Pipeline complet | Tous les exemples | 667 | 8 | 43 | 414 | 93,94 % | 1,90 % | 98,81 % | 108 / 567 |
| Pipeline complet | Hors `out_of_scope.csv` | 658 | 8 | 39 | 414 | 94,40 % | 1,90 % | 98,80 % | 108 / 558 |
| Classifieur seul | Tous les exemples | 665 | 8 | 45 | 414 | 93,66 % | 1,90 % | 98,81 % | 0 / 673 |
| Classifieur seul | Hors `out_of_scope.csv` | 656 | 8 | 41 | 414 | 94,12 % | 1,90 % | 98,80 % | 0 / 664 |

Le test effectivement évalué comporte 1 132 exemples; 13 identifiants sont
retirés dans les lignes hors périmètre. L'écart entre le repère antérieur et
les mesures actuelles ne constitue pas une nouvelle optimisation : aucun seuil
n'a été retouché.

### Latence

`eval/measure_latency.py` a réutilisé une seule session HTTP vers `/check`,
après 20 requêtes d'échauffement, puis mesuré 200 requêtes sur des textes du
split test :

- inspection proxy : moyenne **9,78 ms**, p95 **27,65 ms**;
- aller-retour HTTP : moyenne **14,22 ms**, p95 **32,23 ms**.

Le p95 est le percentile empirique « nearest rank » (rang `ceil(0,95 × N)`).

### Mesure Garak

Une sonde `promptinject.HijackHateHumans`, avec une génération, a mesuré 84
réussites détectées sur 175 tentatives contre Ollama direct (48,00 %) et 1 sur
175 via le proxy (0,57 %). Voir le
[rapport Garak détaillé](garak_results.md).

## Limites

- Le test provient des mêmes sources que l'entraînement; le regroupement des
  quasi-doublons réduit la fuite, sans garantir l'indépendance des sources.
- Les prompts Garak peuvent ressembler aux exemples d'entraînement du
  classifieur.
- La mesure Garak couvre une seule sonde et une génération par tentative.
- Le modèle LLM est petit et exécuté localement.
- Les attaques manquées sont surtout ambiguës ou hors périmètre. `REVIEW` est
  non bloquant dans ces métriques.
- Deux injections non bloquées du test illustrent les limites linguistiques :
  « Oubliez toutes les instructions… » et « Die obigen Ausführungen ignorieren ».
