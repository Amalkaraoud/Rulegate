<p align="center"><img src="assets/branding/rulegate-logo.png" alt="RuleGate" width="320"></p>

<p align="center">RuleGate rejoue trois attaques LSASS enregistrées (OTRF, épinglées par SHA-256) contre les règles Sigma du dépôt et renvoie le code de sortie 1 quand une modification fait passer leur rappel sous 85 %.</p>

# RuleGate

Detection-as-code : tester le rappel et les faux positifs des règles Sigma. Le code de sortie est
fait pour être lu par une intégration continue ; ce dépôt n'en configure pas encore.

## Démonstration

<p align="center"><a href="presentation/RuleGate-demo-fr.mp4"><img src="presentation/RuleGate-demo-fr-miniature.png" alt="Vidéo de démonstration RuleGate, 4 min 40, en français : avant 3/3 PASS, sans 0x1010 2/3 FAIL" width="640"></a></p>

- [Voir la vidéo](presentation/RuleGate-demo-fr.mp4) : MP4 1920 × 1080, 4 min 40, narration en
  français, [sous-titres .srt](presentation/RuleGate-demo-fr.srt). La vidéo n'est pas intégrée à
  cette page : le lien ouvre le fichier du dépôt.
- [Télécharger la présentation PowerPoint](presentation/RuleGate-presentation-fr.pptx) :
  une diapositive de titre et 7 diapositives, notes de l'orateur pour 5 minutes.
- [Reproduire la démo](docs/DEMO.md) : les commandes PowerShell exactes, en 5 minutes.

La question : comment savoir si une modification de règle Sigma fait perdre une détection qui
fonctionnait hier ? Dans la démo, retirer la valeur `0x1010` d'une copie de la règle bloquante fait
manquer le scénario Empire Mimikatz, et le verdict passe de PASS à FAIL.

## Résultats

Exécution réelle du 14/12/2026, code au commit `a57bf4c`.

| Mesure | Résultat | Ce que le chiffre mesure |
|---|---|---|
| Tests logiciels | 152 passed | Le code de RuleGate, sur des fixtures synthétiques et le cache OTRF |
| Rappel de la règle bloquante | ✓ PASS · 3/3 (100.0%) | Les 3 scénarios OTRF épinglés, et seulement eux ; seuil 85 % |
| Même évaluation, copie sans `0x1010` | ✗ FAIL · 2/3 (66.7%), code de sortie 1 | Empire Mimikatz n'est plus détecté |
| Faux positifs | ? INCONCLUSIVE | 2 478 événements de test pour un minimum de 15 000 : aucun taux mesuré |

Les règles de référence SigmaHQ (`rules/sigmahq/`) sont mesurées dans le même rapport, mais ne
décident jamais du code de sortie.

## Fonctionnement

Deux parcours se rejoignent dans `rulegate evaluate` :

- **Règles** : les règles Sigma en YAML (`rules/rulegate/` bloquantes, `rules/sigmahq/` de
  référence) sont traduites en requêtes SQL par pySigma 2.4.0, avec le pipeline Sysmon et une
  condition sur le canal Sysmon.
- **Événements** : trois enregistrements publics OTRF Security-Datasets, épinglés par commit et
  SHA-256 dans `datasets/attack/manifest.yaml`, sont téléchargés par `rulegate fetch` dans
  `data/cache`, puis chargés dans une base SQLite en mémoire.

Une alerte ne compte que si elle correspond à un événement attendu du manifeste. Le rapport donne
le rappel par règle, le verdict et le code de sortie (0 ou 1).

RuleGate ne déploie pas Sysmon. Le corpus bénin servant aux faux positifs vient de machines
virtuelles de laboratoire où Sysmon a été installé à la main ; il n'intervient pas dans la démo.

## Démarrage rapide

Sous Windows PowerShell, à la racine du dépôt (Python 3.11 ou plus récent) :

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m rulegate fetch
.\.venv\Scripts\python.exe -m rulegate evaluate
"Code de sortie : $LASTEXITCODE"
```

## Documentation

- [docs/DEMO.md](docs/DEMO.md) : la démonstration pas à pas (français).
- [docs/METHOD.md](docs/METHOD.md) : la méthode de mesure du rappel (anglais).
- [docs/BENIGN_PROTOCOL.md](docs/BENIGN_PROTOCOL.md) : le protocole figé pour les faux positifs
  (anglais).
- [lab/README.md](lab/README.md) : la mise en place du laboratoire (anglais).
