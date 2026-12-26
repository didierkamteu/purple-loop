# Validation dans le lab — Règle Wazuh 100102

## Portée du statut « testé dans le lab »

Ce document ne couvre **que la règle Wazuh 100102** (`rules/wazuh/purplelab_rules.xml`, T1136.001). Les autres règles conservent leur statut propre : « testé hors ligne », « testé dans le lab » ou « non testé ».

Les résultats ci-dessous ont été **observés dans le lab par l'utilisateur** et consignés ici ; ils n'ont pas été rejoués dans l'environnement de ce dépôt.

## Contexte et versions

| Élément | Valeur |
|---------|--------|
| Date du compte-rendu | 2026-12-26 |
| Wazuh manager | 4.14.12 (version confirmée dans le lab le 2026-12-26) |
| Sysmon | déployé sur la VM Windows (version exacte non renseignée) |
| Règle | `100102` — « PurpleLoop: local account created with net user », niveau 12, `if_group: sysmon_event1`, MITRE `T1136.001` |
| Fichier du dépôt | `rules/wazuh/purplelab_rules.xml` (avec `100100`, `100101`, `100102`) |

## Commandes exécutées dans la VM et résultats confirmés

Le mot de passe de la commande de test n'est **pas reproduit** ci-dessous ni dans le dépôt (`<mdp>`) ; l'événement capturé porte `REDACTED`.

| Commande | Résultat observé | Statut |
|----------|------------------|--------|
| `net user pltest3 <mdp> /ad` | **Déclenchement de la règle 100102** | ✅ testé dans le lab (positif) ; `/ad` est le raccourci confirmé de `/add` |
| `net user pltest3 /active:no` | **Aucun déclenchement de la règle 100102** | ✅ testé dans le lab (négatif) |
| `net user pltest3 /delete` | **Aucun déclenchement de la règle 100102** | ✅ testé dans le lab (négatif) ; supprime aussi le compte de test |

Action de test bénigne : création, désactivation puis suppression du compte local de test `pltest3`. Aucun logiciel malveillant, aucun secret conservé.

## Événement réel du lab ajouté aux tests Sigma

Un événement Sysmon Event ID 1 réel, déjà anonymisé côté mot de passe (`REDACTED`), a été ajouté **tel quel** à `tests/net_user_add/positive/events.json` (6 événements synthétiques + 1 réel = 7).

Caractéristiques notables de cet événement :
- `UtcTime: 2026-12-26 18:52:48.741`, `Image: C:\Windows\System32\net1.exe`, `OriginalFileName: net1.exe` ;
- `CommandLine: C:\WINDOWS\system32\net1 user pltest3 REDACTED /ad` (chemin complet non guilleté, raccourci `/ad`) ;
- `ParentImage: C:\Windows\System32\net.exe`, `ParentCommandLine: "C:\WINDOWS\system32\net.exe" user pltest3 REDACTED /ad` : la délégation `net.exe` → `net1.exe` est bien observée, une seule alerte attendue sur `net1.exe`.

Il est **évalué hors ligne** avec Zircolite 4.11.0 (`python scripts/run_tests.py`) :
- `net_user_add` positif : **7/7 détections** (`positive_exact: 7`), dont l'événement du lab ;
- `net_user_add` négatif : **0/5** (`negative_max: 0`) ;
- `powershell_encoded` (cas 1) : **18/18** positifs, **0/7** négatifs ; `schtasks_create` (cas 2) : **5/5**, **0/4** — non régressés.

La règle Sigma `rules/sigma/net_user_add.yml` reste « testé hors ligne » ; seule la règle Wazuh `100102` est « testée dans le lab » pour les 3 commandes ci-dessus.

## Choix techniques de la règle 100102

- **`if_group>sysmon_event1`** : s'appuie sur le décodeur Sysmon intégré de Wazuh pour l'Event ID 1.
- **`<field name="win.eventdata.image" type="pcre2">(?i)\\net1\.exe$</field>`** : équivalent Wazuh du `Image|endswith: '\net1.exe'` de la règle Sigma ; cible le processus `net1.exe` pour éviter deux alertes par action (`net.exe` parent + `net1.exe` enfant).
- **`<field name="win.eventdata.commandLine" type="pcre2">(?i)net1(\.exe)?[\\"]*\s+users?\s+.*\s[\\"]*(?:-|/|–|—|―)add?\b</field>`** : `add?` couvre `/add` et le raccourci `/ad` confirmé dans le lab ; `[\\"]*` tolère guillemets et séparateurs de chemin autour de `net1` et du commutateur ; le `\b` final empêche la confusion avec `/active`.
- **Absence de filtre `/domain`** : volontaire, pour ne pas masquer une création locale (voir `docs/net_user_limitations.md`).
- **ID 100102** : plage personnalisée Wazuh (100000–120000), sans collision avec les règles fournies ni avec `100100`/`100101`.

## Limites

- Les limites de couverture de la règle Sigma sont détaillées dans `docs/net_user_limitations.md` et s'appliquent aussi à la règle Wazuh : `/domain` non filtré, `New-LocalUser`, interface graphique, API/SAM/WMI, exécutable renommé, dépendance à `net1.exe`, autres obfuscations.
- Dans le lab, seules les 3 commandes ci-dessus ont été confirmées : les autres variantes de syntaxe, de guillemets, `/domain` ou de chemins ne sont **pas** marquées « testé dans le lab ».
- Aucun taux de faux positifs ni de couverture globale n'est publié : seuls les résultats observés sont rapportés.
