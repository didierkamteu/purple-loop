# Purple Loop

Détection-as-code dans un lab personnel isolé (dépôt public).

## Objectif et périmètre v1

Construire et évaluer des règles de détection sur 3 cas d'usage de création de processus Windows, avec les **règles Sigma comme source de référence** :

| Cas d'usage | Tactique / Technique | Règle Sigma | Statut hors ligne (Sigma / Zircolite) | Statut lab (Wazuh) |
|-------------|----------------------|-------------|---------------------------------------|--------------------|
| PowerShell avec commande encodée | T1059.001 | `rules/sigma/powershell_encoded.yml` | **testé hors ligne** (17 événements synthétiques + 1 événement réel anonymisé du lab) | **testé dans le lab** : `rules/wazuh/purplelab_rules.xml` règle `100100` uniquement (2026-12-26, Wazuh 4.14.12 ; voir `docs/wazuh_rule_100100.md`) |
| Création d'une tâche planifiée (`schtasks.exe`) | T1053.005 | `rules/sigma/schtasks_create.yml` | **testé hors ligne** (4 positifs synthétiques + 1 événement réel anonymisé du lab = 5/5 ; 0/4 négatif ; voir `docs/schtasks_limitations.md`) | **testé dans le lab** : `rules/wazuh/purplelab_rules.xml` règle `100101` uniquement (2026-12-26, Wazuh 4.14.12 ; voir `docs/wazuh_rule_100101.md`) |
| Création d'un compte local (`net user(s) /add`, `/ad`) | T1136.001 | `rules/sigma/net_user_add.yml` | **testé hors ligne** (6 positifs synthétiques + 1 événement réel anonymisé du lab = 7/7 ; 0/5 négatif ; voir `docs/net_user_limitations.md` et `docs/net_user_ad_discovery.md`) | **testé dans le lab** : `rules/wazuh/purplelab_rules.xml` règle `100102` uniquement (2026-12-26, Wazuh 4.14.12 ; voir `docs/wazuh_rule_100102.md`) |

**Distinction des statuts** (obligatoire dans la documentation) :
- **testé hors ligne** : règle Sigma évaluée par Zircolite sur un jeu d'événements enregistrés (JSON), dans la CI ou en local. Un événement réel capturé dans le lab, anonymisé puis rejoué depuis un fichier JSON, relève de ce statut.
- **testé dans le lab** : règle Wazuh (XML) vérifiée sur la collecte réelle Sysmon → agent Wazuh → manager Wazuh, avec nettoyage des données avant publication.
- **non testé** : aucune évaluation réalisée.

Hors périmètre v1 : Elastic, Linux, Caldera, YARA. Atomic Red Team viendra en v3.

## Structure

- `docs/` : installation du lab, méthode, limites des règles, fiches des cas d'usage.
- `rules/sigma/` : règles Sigma (référence).
- `rules/wazuh/` : règles Wazuh XML, écrites et vérifiées à part.
- `tests/<cas>/positive/` et `tests/<cas>/negative/` : événements enregistrés (JSON), au moins un positif et un négatif par règle.
- `tests/manifest.json` : liste des cas évalués et nombres d'alertes attendus.
- `scripts/` : vérification des résultats Zircolite et orchestration des tests.
- `reports/` : rapports d'évaluation.
- `.github/workflows/ci.yml` : validation et évaluation automatiques.

## Versions fixées

| Outil | Version |
|-------|---------|
| Python | 3.14 |
| sigma-cli | 4.2.0 |
| Zircolite | 4.11.0 |

## Exécuter les tests localement

```bash
sigma check rules/sigma/*.yml
python scripts/run_tests.py
```

`scripts/run_tests.py` appelle Zircolite sur chaque dossier `tests/<cas>/{positive,negative}/events.json`, puis vérifie les résultats avec `scripts/check_results.py` selon `tests/manifest.json`. Les fichiers `detected_events.json` et `zircolite.log` générés par Zircolite sont ignorés par Git : ils sont régénérés à chaque exécution et publiés en artifact par la CI.

La CI échoue si une règle Sigma est invalide, si un test positif ne déclenche pas le nombre attendu d'alertes, ou si un test négatif déclenche une alerte.

## Ajouter un cas d'usage

1. Écrire la règle Sigma dans `rules/sigma/<cas>.yml` (source de référence).
2. Ajouter `tests/<cas>/positive/events.json` et `tests/<cas>/negative/events.json` (données anonymisées, sans secret, IP réelle, nom de machine ou utilisateur personnel).
3. Déclarer le cas dans `tests/manifest.json` avec le chemin de la règle, le nombre exact d'alertes attendues en positif et le maximum en négatif (`0`).
4. Documenter la méthode et les limites dans `docs/`, avec le statut exact (« testé hors ligne », « testé dans le lab » ou « non testé »).
5. Si une règle Wazuh XML est créée, la placer dans `rules/wazuh/` et ne la marquer « testée dans le lab » qu'après vérification effective sur la collecte du lab.

## Règles de contribution

Voir `AGENTS.md` : petites étapes avec validation avant codage, explication des choix techniques, au moins un test positif et un test négatif par règle, aucune invention de résultat ou de chiffre de couverture, aucun secret ni donnée personnelle, aucun code ou donnée provenant d'une entreprise, pas de runner auto-hébergé, uniquement des actions de test bénignes avec nettoyage, aucune ligne `Co-Authored-By` dans les commits.
