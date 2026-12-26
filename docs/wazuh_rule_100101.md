# Validation dans le lab — Règle Wazuh 100101

Validation de la règle Wazuh `100101` (`rules/wazuh/purplelab_rules.xml`, T1053.005) sur la collecte du lab.

## Contexte et versions

| Élément | Valeur |
|---------|--------|
| Date du compte-rendu | 2026-12-26 |
| Wazuh manager | 4.14.12 (version confirmée dans le lab le 2026-12-26) |
| Sysmon | déployé sur la VM Windows (version exacte non renseignée) |
| Règle | `100101` — « PurpleLoop: scheduled task created with schtasks », niveau 12, `if_group: sysmon_event1`, MITRE `T1053.005` |
| Fichier du dépôt | `rules/wazuh/purplelab_rules.xml` (avec `100100`) |

## Commandes exécutées dans la VM et résultats confirmés

| Commande | Résultat observé | Statut |
|----------|------------------|--------|
| `schtasks /create /tn PurpleLoopTest /tr "cmd.exe /c echo http://example.test/?id=1" /sc once /st 23:59 /f` | **Déclenchement de la règle 100101** | ✅ testé dans le lab (positif) |
| `schtasks /query /tn PurpleLoopTest` | **Aucun déclenchement de la règle 100101** | ✅ testé dans le lab (négatif) |
| `schtasks /delete /tn PurpleLoopTest /f` | **Aucun déclenchement de la règle 100101** | ✅ testé dans le lab (négatif) ; supprime aussi la tâche de test |
| `schtasks /create /?` | **Aucun déclenchement de la règle 100101** | ✅ testé dans le lab (négatif, aide) |

La tâche `PurpleLoopTest` est créée puis supprimée ; la commande `/tr` se limite à un `echo` vers `example.test`.

## Événement réel du lab ajouté aux tests Sigma

Un événement Sysmon Event ID 1 réel et anonymisé (`UtcTime: 2026-12-26 17:48:11.717`, `Image: C:\Windows\System32\schtasks.exe`, `CommandLine` avec `/create` et `/tr "cmd.exe /c echo http://example.test/?id=1"`) a été ajouté **tel quel** à `tests/schtasks_create/positive/events.json` (4 événements synthétiques + 1 réel = 5).

Il est **évalué hors ligne** avec Zircolite 4.11.0 (`python scripts/run_tests.py`) :
- `schtasks_create` positif : **5/5 détections** (`positive_exact: 5`), dont l'événement du lab ;
- `schtasks_create` négatif : **0/4** (`negative_max: 0`) ;
- `powershell_encoded` (cas 1) : **18/18** positifs, **0/7** négatifs (non régressé).

La règle Sigma `rules/sigma/schtasks_create.yml` reste « testé hors ligne » ; seule la règle Wazuh `100101` est « testée dans le lab » pour les 4 commandes ci-dessus.

## Choix techniques de la règle 100101

- **`if_group>sysmon_event1`** : s'appuie sur le décodeur Sysmon intégré de Wazuh pour l'Event ID 1.
- **`<field name="win.eventdata.image" type="pcre2">(?i)\\schtasks\.exe$</field>`** : équivalent Wazuh du `Image|endswith: '\schtasks.exe'` de la règle Sigma.
- **`<field name="win.eventdata.commandLine" type="pcre2">(?i)\s[\\"]*(?:-|/|–|—|―)create\b</field>`** : couvre `/create`, `-create`, les tirets Unicode et les guillemets/plaintes autour du séparateur (aligné sur la regex Sigma `\s"?[-/–—―]create\b`).
- **`<field ... negate="yes">(?i)create[\\"]*\s+[\\"]*(?:-|/|–|—|―)\?[\\"]*\s*$</field>`** : exclut l'aide `/create /?` uniquement en fin de ligne, ce qui laisse détecter une URL contenant `/?` dans `/tr` (vérifié en lab sur la commande positive et hors ligne sur le test positif n° 4).
- **ID 100101** : plage personnalisée Wazuh (100000–120000), sans collision avec les règles fournies ni avec `100100`.

## Limites

- Les limites de couverture de la règle Sigma sont détaillées dans `docs/schtasks_limitations.md` et s'appliquent aussi à la règle Wazuh : `/change`, création par PowerShell (`Register-ScheduledTask`), interface graphique, API/COM, exécutable renommé, wrappers, création distante `/s`.
- Dans le lab, seules les 4 commandes ci-dessus ont été vérifiées ; les autres variantes de syntaxe, de guillemets ou de préfixes restent hors de cette validation.
