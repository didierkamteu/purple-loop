# Purple Loop

Détection-as-code dans un lab personnel isolé (dépôt public).

## Problème traité et chaîne de travail

Construire et évaluer des règles de détection reproductibles sur **trois cas d'usage de création de processus Windows** : PowerShell avec commande encodée, création de tâche planifiée et création de compte local.

La chaîne est la suivante :

1. **Sigma (`rules/sigma/`) = source de référence.** Trois règles YAML (`process_creation`, `product: windows`), chacune associée à une technique MITRE ATT&CK.
2. **Tests enregistrés (`tests/`).** Pour chaque cas, `positive/events.json` et `negative/events.json` (Sysmon Event ID 1 au format JSON, données synthétiques neutres ou événements réels anonymisés du lab) et `tests/manifest.json` qui fixe le nombre exact d'alertes attendues (`positive_exact`) et le maximum toléré en négatif (`negative_max: 0`).
3. **CI (`.github/workflows/ci.yml`) = évaluation hors ligne.** Sur `push`/`pull_request` vers `main`, sur `ubuntu-latest` : `sigma check rules/sigma/*.yml` puis `python scripts/run_tests.py`, qui appelle Zircolite sur chaque jeu, supprime tout résultat précédent, vérifie la couverture règle ↔ tests et les comptes d'alertes. La CI échoue si une règle est invalide, si un test positif ne déclenche pas le nombre attendu, ou si un test négatif déclenche. Les `detected_events.json` sont publiés en artifact et ignorés par Git.
4. **Wazuh (`rules/wazuh/purplelab_rules.xml`) = vérification dans le lab, écrite séparément.** Les règles XML Wazuh sont **écrites à part** des règles Sigma : il n'y a pas de traduction automatique Sigma → Wazuh, et la CI n'évalue **pas** les règles Wazuh. Elles sont déployées sur le manager du lab et confirmées manuellement sur la collecte réelle Sysmon → agent → manager, puis consignées dans `docs/wazuh_rule_*.md`.

**Statuts employés dans le tableau ci-dessous** :
- **testé hors ligne** : règle Sigma évaluée par Zircolite sur des événements JSON (y compris un événement réel du lab rejoué depuis un fichier).
- **testé dans le lab** : règle Wazuh vérifiée sur la collecte Sysmon → agent → manager, pour les commandes indiquées dans sa fiche.
- **non testé** : pas d'évaluation réalisée.

## Les 3 cas d'usage (v1)

| Cas | Technique ATT&CK | Tests hors ligne (Sigma / Zircolite 4.11.0) | Vérification dans le lab (Wazuh 4.14.12, 2026-12-26) | Limites documentées |
|-----|------------------|---------------------------------------------|------------------------------------------------------|---------------------|
| PowerShell avec commande encodée | T1059.001 | `rules/sigma/powershell_encoded.yml` : **18/18** positifs (17 synthétiques + 1 événement réel anonymisé du lab), **0/7** négatifs | Règle `100100` : `-enc` déclenche, `-Encoding utf8` non (`docs/wazuh_rule_100100.md`) | Exécutable renommé, `-enc` sans espace, pas de validation Base64, argument ≥ 8 caractères après `-e`, `product: windows` (`docs/rule_limitations.md`) |
| Création de tâche planifiée (`schtasks.exe`) | T1053.005 | `rules/sigma/schtasks_create.yml` : **5/5** positifs (4 synthétiques + 1 événement réel anonymisé du lab), **0/4** négatifs | Règle `100101` : `/create` déclenche, `/query`, `/delete`, `/create /?` non (`docs/wazuh_rule_100101.md`) | `/change`, PowerShell `Register-ScheduledTask`, interface graphique, API/COM, exécutable renommé, création distante `/s`, filtre d'aide terminal (`docs/schtasks_limitations.md`) |
| Création de compte local (`net user(s) /add`, `/ad`) | T1136.001 | `rules/sigma/net_user_add.yml` : **7/7** positifs (6 synthétiques + 1 événement réel anonymisé avec mot de passe `REDACTED`), **0/5** négatifs | Règle `100102` : `/ad` déclenche, `/active:no` et `/delete` non (`docs/wazuh_rule_100102.md`) | `/domain` non filtré (T1136.002), `New-LocalUser`, interface graphique, API/SAM/WMI, exécutable renommé, dépendance à `net1.exe`, autres obfuscations (`docs/net_user_limitations.md`, `docs/net_user_ad_discovery.md`) |

Ces comptes correspondent aux jeux déclarés dans `tests/manifest.json` et vérifiés avec Zircolite 4.11.0.

## Failles trouvées par les tests et corrigées

| Faille | Cause | Correction et commits |
|--------|-------|-----------------------|
| **Filtre `-ExecutionPolicy` trop large** | La première règle excluait toute ligne contenant `-ExecutionPolicy`, ce qui masquait une vraie commande encodée du type `-ExecutionPolicy Bypass -enc ...` | Retrait du filtre et ajout de tous les préfixes de `-EncodedCommand` : `e624bf4` |
| **Faux positifs sur `-Encoding` (et `-Enabled`, `-File`)** | Le matching par `CommandLine|contains` sur des préfixes courts (`-e`, `-en`, …) déclenchait sur `Out-File ... -Encoding utf8`, `Set-Service ... -Enabled` ou `-File` | Réécriture avec `CommandLine|re|i` exigeant séparateur + préfixe + espace, puis resserrement sur un argument de type Base64 d'au moins 8 caractères et test négatif dédié : `b30e835`, `1295b31` |
| **Filtre d'aide `/?` pouvant masquer une création** | Un filtre large sur `/?` aurait exclu `schtasks.exe /create /tr "http://.../?id=1"` (URL dans `/tr`) tout en devant exclure l'aide `/create /?` | `filter_help` ancré en fin de ligne (`\s"?[-/–—―]create"?\s+"?[-/–—―]\?"?\s*$`), couvert par un positif URL avec `/?` et un négatif `/create /?` : `df7c395`, confirmé dans le lab par `b971579` |
| **Abréviation `/ad` non détectée** | `net user X <mdp> /ad` crée bien le compte dans le lab, mais la regex `add\b` exigeait le mot complet `/add` | Test positif `/ad` + négatif `/active:no` commités d'abord en échec (CI 5/6) dans `68803a7`, puis passage à `add?\b` (le `\b` évitant la confusion avec `/active`) et documentation dans `0590ade` ; événement réel et règle Wazuh `100102` dans `4fb58c7` |

Autres jalons de la chaîne : `5be2d17` (chaîne minimale), `8d47e3a` et `83b7af6` (fiabilité de la CI), `9f4cb09`, `e2d7a59`, `b971579`, `4fb58c7` (événements réels anonymisés et règles Wazuh confirmées).

## Comment reproduire

Versions fixées : **Python 3.14**, **sigma-cli 4.2.0**, **pySigma 2.5.0**, **Zircolite 4.11.0** (voir `.github/workflows/ci.yml`).

```bash
python -m pip install "sigma-cli==4.2.0" "pySigma==2.5.0"
# Télécharger Zircolite 4.11.0 linux-x64 depuis les releases GitHub et mettre le dossier dans PATH
sigma check rules/sigma/*.yml
python scripts/run_tests.py
```

`scripts/run_tests.py` lit `tests/manifest.json`, vérifie que chaque règle Sigma a un cas et chaque cas une règle, puis appelle Zircolite sur `tests/<cas>/{positive,negative}/events.json` et contrôle les alertes avec `scripts/check_results.py`. Pour reproduire la CI complète, il suffit de pousser sur `main` ou d'ouvrir une PR : GitHub Actions exécute les mêmes commandes sur `ubuntu-latest` et publie `tests/**/detected_events.json`.

Pour la partie **lab** (facultative, hors CI) : `docs/lab_setup.md` décrit le montage VM Windows + Sysmon + agent Wazuh sur manager 4.14.12, le déploiement de `rules/wazuh/purplelab_rules.xml` et les précautions d'anonymisation. Les événements et commandes confirmés sont détaillés dans `docs/wazuh_rule_100100.md`, `docs/wazuh_rule_100101.md` et `docs/wazuh_rule_100102.md`.

## Ce qui n'est pas fait

- Pas de mesure du taux de faux positifs sur du trafic normal ni de couverture globale : les résultats présentés portent uniquement sur les jeux de tests et les commandes vérifiées.
- **Hors périmètre v1** : Linux, Elastic, YARA, Atomic Red Team (prévu v3), Caldera.
- **Couverture non traitée** : créations via PowerShell (`New-LocalUser`, `Register-ScheduledTask`), interface graphique, API/COM/SAM, `schtasks /change`, séparation T1136.001 / T1136.002 (`/domain`), corrélation avec les Event ID 4698/4720, `OriginalFileName`, validation Base64, obfuscations au-delà des syntaxes testées.

## Structure et contribution

- `docs/` : montage du lab, méthode, limites des règles, comptes-rendus des vérifications en lab.
- `rules/sigma/` (référence) et `rules/wazuh/` (à part).
- `tests/<cas>/{positive,negative}/` et `tests/manifest.json`.
- `scripts/`, `reports/`, `.github/workflows/`.

Le déroulement des contributions est décrit dans `AGENTS.md`.
