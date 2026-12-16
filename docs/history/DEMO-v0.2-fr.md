> **Version note.** This French walkthrough describes the v0.2 demonstration (3 OTRF
> scenarios, `rulegate fetch` and `rulegate evaluate`), which matches the video and slides in
> `presentation/`. For v0.3, run `rulegate demo` and see the [README](../../README.md) and
> [CLI.md](../CLI.md).

# Démonstration de RuleGate en cinq minutes

RuleGate teste des règles Sigma comme du code. `evaluate` mesure le **rappel** sur des jeux
d'attaque publics (OTRF) et le **taux de faux positifs** sur un corpus benin de laboratoire. Son
code de sortie bloque une modification qui dégrade une règle bloquante, comme le ferait un test
unitaire en intégration continue.

Ce que la démonstration garantit :

- **Tout reste local.** Aucune commande ne télécharge : les trois jeux OTRF sont lus dans
  `data\cache` et vérifiés par SHA-256.
- **Le jeu de test reste scellé.** Aucune commande ne lit les données du laboratoire et `test-run`
  n'est jamais lancé.
- **Le dépôt n'est pas modifié.** La copie de règle et les rapports vont dans
  `%TEMP%\rulegate-demo`.

Les résultats ci-dessous ont été observés le 14/12/2026 sous Windows PowerShell 5.1, au commit
`a57bf4c`.

| Étape | Durée |
|---|---|
| 0. Préparation | avant la présentation |
| 1. Évaluation de référence | 1 min |
| 2. Une modification refusée | 1 min 30 |
| 3. Tests logiciels | 1 min |
| 4. Faux positifs | 45 s |
| 5. Bilan | 45 s |

## 0. Préparation (avant la présentation)

Sur une copie neuve du dépôt, installe d'abord l'environnement une seule fois (Python 3.11 ou
plus récent). `fetch` est la seule commande qui télécharge : elle place les trois jeux OTRF dans
`data\cache` et vérifie leur SHA-256.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m rulegate fetch
```

Ouvre ensuite Windows PowerShell à la racine du dépôt et colle ce bloc :

```powershell
$py   = ".\.venv\Scripts\python.exe"
$demo = Join-Path $env:TEMP "rulegate-demo"
New-Item -ItemType Directory -Force -Path "$demo\rules" | Out-Null
$env:PYTHONUTF8 = "1"
& $py -m rulegate --version
(Get-ChildItem data\cache\*.zip).Count
```

Résultat attendu : `rulegate 0.2.0.dev0`, puis `3` (les trois jeux OTRF sont en cache).
Garde la même fenêtre jusqu'à la fin : les étapes suivantes réutilisent `$py` et `$demo`.

## 1. Évaluation de référence

```powershell
& $py -m rulegate evaluate --report "$demo\reference.md" | Out-Null
"Code de sortie : $LASTEXITCODE"
Select-String -Path "$demo\reference.md" -SimpleMatch -Pattern "| gating |", "| reference |", "never block", "**Gate:" | ForEach-Object { $_.Line }
```

Résultat observé :

```text
Code de sortie : 0
- Gating rules (`rules/rulegate/`) decide the exit code; reference rules (`rules/sigmahq/`) never block.
| rules/rulegate/lsass_suspicious_access.yml | gating | 3/3 (100.0%) | PASS | INCONCLUSIVE (no benign corpus) |
| rules/sigmahq/proc_access_win_lsass_memdump.yml | reference | 2/3 (66.7%) | FAIL | INCONCLUSIVE (no benign corpus) |
| rules/sigmahq/proc_access_win_lsass_susp_access_flag.yml | reference | 0/3 (0.0%) | FAIL | INCONCLUSIVE (no benign corpus) |
**Gate: PASS** (exit code 0)
```

À dire : la règle bloquante détecte les 3 scénarios OTRF, au-dessus du seuil de 85 %. Les deux
règles SigmaHQ échouent sur le rappel, mais la ligne `never block` du rapport explique pourquoi le
code de sortie reste 0 : seules les règles de `rules/rulegate/` décident.

## 2. Une modification refusée

On retire `0x1010` d'une **copie temporaire** de la règle bloquante, comme le ferait quelqu'un
qui veut réduire le bruit. Une configuration de démo pointe vers cette copie ; la règle du dépôt ne
change pas.

```powershell
Get-Content rules\rulegate\lsass_suspicious_access.yml | Where-Object { $_ -notmatch "'0x1010'" } | Set-Content -Encoding UTF8 "$demo\rules\lsass_suspicious_access.yml"
Compare-Object (Get-Content rules\rulegate\lsass_suspicious_access.yml) (Get-Content "$demo\rules\lsass_suspicious_access.yml")
(Get-Content rulegate.yaml) -replace "gating: rules/rulegate", "gating: '$($demo -replace '\\', '/')/rules'" | Set-Content -Encoding UTF8 "$demo\rulegate-demo.yaml"
& $py -m rulegate --config "$demo\rulegate-demo.yaml" evaluate --report "$demo\modifiee.md" | Out-Null
"Code de sortie : $LASTEXITCODE"
Select-String -Path "$demo\modifiee.md" -SimpleMatch -Pattern "| Rule | otrf", "lsass_suspicious_access.yml", "**Gate:" | ForEach-Object { $_.Line }
```

Résultat observé (le chemin du dossier temporaire est abrégé en `…`) :

```text
InputObject            SideIndicator
-----------            -------------
            - '0x1010' <=
Code de sortie : 1
| …/rulegate-demo/rules/lsass_suspicious_access.yml | gating | 2/3 (66.7%) | FAIL | INCONCLUSIVE (no benign corpus) |
| Rule | otrf-empire-mimikatz-logonpasswords | otrf-cmd-lsass-dumpert-syscalls | otrf-rdp-taskmanager-lsass-dump |
| …/rulegate-demo/rules/lsass_suspicious_access.yml | missed (0 expected / 0 alerts) | detected (2 expected / 2 alerts) | detected (2 expected / 3 alerts) |
**Gate: FAIL** (exit code 1)
```

À dire : RuleGate refuse cette modification parce que, sans `0x1010`, la règle bloquante ne
détecte plus le scénario Empire Mimikatz : son rappel tombe à 2/3 (66,7 %), sous le seuil de 85 %
fixé dans `rulegate.yaml`, et `evaluate` sort avec le code 1.

## 3. Tests logiciels

```powershell
& $py -m pytest -q | Select-Object -Last 1
"Code de sortie : $LASTEXITCODE"
```

Résultat observé (la durée varie d'une exécution à l'autre) :

```text
152 passed in 33.20s
Code de sortie : 0
```

À dire : ces 152 tests vérifient le logiciel sur des fixtures synthétiques et le cache OTRF. Ils
couvrent le calcul du rappel, le dénominateur commun des faux positifs, l'exportateur
pseudonymisant, la porte P0 et le journal du test unique. Ils ne lisent aucune donnée du
laboratoire.

## 4. Faux positifs

```powershell
Select-String -Path "$demo\reference.md" -CaseSensitive -SimpleMatch -Pattern "No benign corpus" | ForEach-Object { $_.Line }
Select-String -Path rulegate.yaml -SimpleMatch -Pattern "min_benign_events:", "manifests: []" | ForEach-Object { $_.Line }
& $py -c "from rulegate.metrics import fp_status; [print('A =', a, '->', fp_status(a, 2478, 2, 15000).status) for a in (0, 2478)]"
```

Résultat observé :

```text
No benign corpus: FP status is `INCONCLUSIVE (no benign corpus)` for every rule.
  min_benign_events: 15000  # below this N, the FP status stays INCONCLUSIVE
  manifests: []              # e.g. datasets/benign/manifest.yaml (see manifest.example.yaml)
A = 0 -> INCONCLUSIVE (N=2478 < 15000)
A = 2478 -> INCONCLUSIVE (N=2478 < 15000)
```

À dire : aucun corpus benin n'est branché dans `evaluate`, car la partie test reste scellée
jusqu'à l'évaluation unique. La collecte courte exploratoire a fourni 2 478 événements test
éligibles. Ce chiffre a été compté par `rulegate size`, qui ne lance aucune règle. La dernière
commande applique la règle de verdict à ce N, sans données : le résultat est INCONCLUSIVE quel que
soit le nombre d'alertes A, puisque le protocole exige au moins 15 000 événements.

## 5. Bilan

| Résultat | Mesure | Statut |
|---|---|---|
| Tests logiciels | 152 tests réussis | OK |
| Rappel sur les trois jeux d'attaque OTRF | règle bloquante 3/3 (100 %), seuil 85 % ; références SigmaHQ 2/3 et 0/3, informatives | PASS |
| Faux positifs | 2 478 événements de test pour un minimum de 15 000 | INCONCLUSIVE |

Ces trois résultats sont distincts :

- les tests montrent que le logiciel fait ce qu'il annonce ;
- le rappel montre que la règle détecte les attaques publiques connues, et l'étape 2 que RuleGate
  bloque une modification qui la dégrade ;
- le taux de faux positifs n'est **pas encore établi**. Il faut un corpus test valide d'au moins
  15 000 événements, collecté pendant au moins 7 jours.

## Nettoyage (facultatif)

```powershell
Remove-Item -Recurse -Force (Join-Path $env:TEMP "rulegate-demo")
```
