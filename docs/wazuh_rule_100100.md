# Validation dans le lab — Règle Wazuh 100100

## Portée du statut « testé dans le lab »

Ce document ne couvre **que la règle Wazuh 100100** (`rules/wazuh/purplelab_rules.xml`, T1059.001). Les autres règles (Sigma, Wazuh futures) conservent leur statut propre : « testé hors ligne », « testé dans le lab » ou « non testé ».

Les résultats ci-dessous ont été **observés dans le lab par l'utilisateur** et consignés ici ; ils n'ont pas été rejoués dans l'environnement de ce dépôt.

## Contexte et versions

| Élément | Valeur |
|---------|--------|
| Date du compte-rendu | 2026-12-26 |
| Wazuh manager | 4.14.12 |
| Sysmon | déployé sur la VM Windows (version non renseignée) |
| Règle | `100100` — « PurpleLoop: PowerShell encoded command », niveau 12, `if_group: sysmon_event1`, MITRE `T1059.001` |
| Fichier du dépôt | `rules/wazuh/purplelab_rules.xml` |

## Commandes exécutées dans la VM et résultats confirmés

| Commande | Résultat observé | Statut |
|----------|------------------|--------|
| `powershell.exe -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAB0AGUAcwB0AA==` | **Déclenchement de la règle 100100** (commande bénigne `Write-Output test` encodée en Base64 UTF-16LE) | ✅ testé dans le lab (positif) |
| `powershell.exe -Command "'x' | Out-File C:\Lab\x.txt -Encoding utf8"` | **Aucun déclenchement de la règle 100100** (`-Encoding utf8` ne correspond pas au préfixe `-e`/`-enc` suivi d'un argument Base64-like) | ✅ testé dans le lab (négatif) |
| `powershell` | Résultat non communiqué | ⬜ non confirmé (non comptabilisé comme test) |

Actions de test bénignes : aucun logiciel malveillant, aucune action destructrice ; le fichier de sortie `C:\Lab\x.txt` généré par la commande négative doit être supprimé après vérification.

## Choix techniques de la règle 100100

- **`if_group>sysmon_event1`** : s'appuie sur le décodeur Sysmon intégré de Wazuh pour l'Event ID 1 (création de processus) ; évite d'évaluer la règle sur d'autres sources.
- **`<field name="win.eventdata.image" type="pcre2">(?i)\\(powershell|pwsh)\.exe$</field>`** : équivalent Wazuh du `Image|endswith` de la règle Sigma `rules/sigma/powershell_encoded.yml` (tolérance à la casse incluse).
- **`<field name="win.eventdata.commandLine" type="pcre2">`** : transposition de la regex Sigma (préfixes `-`/`/`/`tirets typographiques`, alias `-ec`/`-e` jusqu'à `-encodedcommand`, argument de ≥ 8 caractères Base64-like), avec `(?i)` pour l'insensibilité à la casse.
- **ID 100100** : dans la plage personnalisée recommandée par Wazuh (100000–120000), sans collision avec les règles fournies.
- La règle Sigma reste la **source de référence** ; la règle Wazuh est une implémentation séparée, vérifiée dans le lab conformément à `AGENTS.md`.

## Montage / déploiement sur le manager (documentation officielle Wazuh)

Les chemins et commandes ci-dessous suivent la documentation Wazuh des règles personnalisées (Wazuh 4.14) :

1. Copier `rules/wazuh/purplelab_rules.xml` dans `/var/ossec/etc/rules/` sur le manager (les fichiers de `/var/ossec/ruleset/rules/` sont écrasés lors des mises à jour ; ne pas y déposer de règles personnalisées).
2. Vérifier la syntaxe et le chargement :
   ```bash
   /var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -E 'WARNING|ERROR|CRITICAL'
   ```
   Note : `-t` peut retourner 0 même en cas d'avertissement (ID dupliqué, parent introuvable) ; il faut lire les lignes d'avertissement (codes 7612, 7617–7620).
3. Tester une ligne de log avec `/var/ossec/bin/wazuh-logtest` (nouvelle session après modification des fichiers).
4. Appliquer pour la génération d'alertes : redémarrer le manager (`systemctl restart wazuh-manager`) ou recharger le ruleset via l'API (`PUT /manager/analysisd/reload`, disponible depuis 4.13.0).

## Limites connues

- Mêmes limites que la règle Sigma documentées dans `docs/rule_limitations.md` (pas de validation du contenu Base64, pas de détection d'un exécutable PowerShell renommé si `win.eventdata.image` ne se termine pas par `powershell.exe`/`pwsh.exe`, etc.).
- La couverture des préfixes n'a été confirmée dans le lab que pour `-enc` (positif) et `-Encoding utf8` (négatif) ; les autres variantes restent **testées hors ligne** uniquement pour Sigma, pas confirmées dans Wazuh.
- Aucune mesure de taux de faux positifs ni de couverture globale n'est publiée : seuls les résultats observés ci-dessus sont rapportés.
