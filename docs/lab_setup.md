# Lab Setup & Real Event Replacement

## Objectif
Monter un lab Windows/Sysmon/Wazuh isolé, rejouer des actions de test bénignes, capturer des événements réels puis les anonymiser avant de les ajouter aux tests du dépôt.

## Architecture du lab
- **Machine Windows de test (VM)** : Sysmon installé, collecte des créations de processus (Event ID 1) et des événements complémentaires (3, 7, 8, 10, 11, 12, 13, 15, 17–20, 22–25).
- **Serveur Wazuh manager** : `4.14.12` (version confirmée dans le lab le 2026-12-26).
- **Isolation** : réseau isolé sans accès Internet ni exposition vers un réseau de production.
- **Sysmon** : déployé sur la VM ; version exacte non renseignée à ce jour (à consigner sans invention).

## Étapes de montage du lab

Aucun mot de passe, aucune clé d'agent, aucune adresse IP réelle ni aucun nom personnel ne doivent apparaître dans le dépôt. Utiliser des valeurs fictives (`<MANAGER_ADDRESS>`, `10.0.0.10` à adapter localement, `LAB-WIN-01`, `labuser`).

### 1. Isoler la VM et le manager
- Configurer la VM Windows sur un réseau interne/isolé (pas de pont vers le réseau de production, pas d'accès Internet).
- Vérifier que la VM peut joindre le manager Wazuh sur le port d'enregistrement/agent, sans exposer le manager hors du lab.

### 2. Installer Sysmon sur la VM
- Télécharger Sysmon depuis Microsoft Sysinternals (binaire officiel) et le placer hors du dépôt ou dans `Lab/` (dossier local ignoré par Git).
- Utiliser une configuration qui **inclut** la création de processus (`ProcessCreate` / Event ID 1). Attention : le brouillon local `Lab/sysmon-config.xml` contient `<ProcessCreate onmatch="exclude" />` et ne collecte donc **pas** l'Event ID 1 ; ne pas l'utiliser tel quel.
- Installer : `sysmon64.exe -accepteula -i <chemin_config_sysmon>`
- Vérifier dans l'observateur d'événements (`Microsoft-Windows-Sysmon/Operational`) qu'un Event ID 1 apparaît lors d'un lancement de `powershell.exe`.
- Relever la version exacte de Sysmon installée et la consigner dans la documentation du lab (inconnue pour l'instant).

### 3. Installer et enregistrer l'agent Wazuh sur la VM
- Installer le paquet agent Wazuh correspondant au manager `4.14.12`.
- Configurer l'adresse du manager (`<address>`) avec une valeur de lab, par exemple `10.0.0.10` (fictive, à adapter).
- Enregistrer l'agent auprès du manager et démarrer le service. La clé d'enregistrement de l'agent est un secret : **ne jamais la committer ni la coller dans un document du dépôt**.
- Vérifier l'état « active » de l'agent et la réception des événements Sysmon côté manager.

### 4. Déployer les règles Wazuh personnalisées sur le manager
Les règles du dépôt sont dans `rules/wazuh/` (source versionnée) ; sur le manager, les règles personnalisées vont dans `/var/ossec/etc/rules/` (jamais dans `/var/ossec/ruleset/rules/`, écrasé lors des mises à jour).
- Copier `rules/wazuh/purplelab_rules.xml` vers `/var/ossec/etc/rules/`.
- Contrôler la syntaxe et le chargement :
  ```bash
  /var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -E 'WARNING|ERROR|CRITICAL'
  ```
  `-t` peut retourner 0 malgré des avertissements (ID dupliqué 7612, parent introuvable 7617–7620) : lire les lignes d'avertissement.
- Tester avec `/var/ossec/bin/wazuh-logtest` (nouvelle session après toute modification).
- Appliquer pour la génération d'alertes : `systemctl restart wazuh-manager` ou `PUT /manager/analysisd/reload` (disponible depuis Wazuh 4.13.0).

### 5. Rejouer les actions de test (bénignes)
Pour chaque cas d'usage (PowerShell encodé, tâche planifiée, compte local) :
1. Exécuter l'action bénigne sur la VM (ex. `powershell.exe -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAB0AGUAcwB0AA==` pour `Write-Output test`).
2. Attendre la collecte côté Wazuh et vérifier l'alerte attendue (ou son absence pour un test négatif).
3. Nettoyer les artefacts créés par l'action (fichiers de sortie, tâches, comptes de test).

### 6. Capturer et anonymiser les événements
1. Extraire les événements Sysmon (Event ID 1) via l'API Wazuh ou l'interface.
2. Remplacer systématiquement avant tout ajout au dépôt :
   - `Computer` → `LAB-WIN-01`
   - `User` → `labuser`
   - IPs privées → `10.0.0.x`
   - Chemins utilisateurs → `C:\\Users\\labuser\\...`
   - Hostnames dans `CommandLine` → `LAB-WIN-01`
3. Sauvegarder au format JSON dans `tests/<cas>/positive/real_events.json` ou `tests/<cas>/negative/real_events.json` (ou les ajouter aux `events.json` existants en conservant les champs anonymisés).
4. Vérifier l'absence de secret, d'IP réelle, de nom de machine ou d'utilisateur personnel avant commit.

### 7. Valider et documenter le statut
- **Hors ligne** : relancer `sigma check rules/sigma/*.yml` et `python scripts/run_tests.py` (Zircolite 4.11.0) avec les événements anonymisés.
- **Dans le lab** : vérifier la règle Wazuh sur la collecte réelle et consigner date, versions, commande exacte et résultat observé.
- Ne marquer « testé dans le lab » **que** les règles/commandes effectivement confirmées ; distinguer toujours « testé hors ligne », « testé dans le lab » et « non testé ».

## Statut des événements et des règles

| Cas d'usage | Synthétique (hors ligne) | Réel (lab, anonymisé) | Sigma / Zircolite (hors ligne) | Wazuh (dans le lab) |
|-------------|--------------------------|-----------------------|--------------------------------|---------------------|
| PowerShell encodé (T1059.001) | ✅ | ✅ (1 événement, 2026-12-23) | ✅ testé hors ligne (18/18 positif, 0/7 négatif) | ✅ testé dans le lab : **règle 100100 uniquement** (2026-12-26, Wazuh 4.14.12) |
| Tâche planifiée via `schtasks.exe` (T1053.005) | ✅ (4 positifs + 4 négatifs) | ✅ (1 événement, 2026-12-26) | ✅ testé hors ligne (5/5 positif, 0/4 négatif) | ✅ testé dans le lab : règle Wazuh `100101` uniquement (2026-12-26, Wazuh 4.14.12) |
| Compte local via `net user` (T1136.001) | ✅ (6 positifs + 5 négatifs) | ✅ (1 événement, 2026-12-26, mot de passe `REDACTED`) | ✅ testé hors ligne (7/7 positif, 0/5 négatif ; `/ad` et `/active:no`, voir `docs/net_user_ad_discovery.md`) | ✅ testé dans le lab : règle Wazuh `100102` uniquement (2026-12-26, Wazuh 4.14.12) |

Détails :
- Événement réel PowerShell : capturé dans le lab (Sysmon Event ID 1), anonymisé, ajouté aux tests positifs ; évalué **hors ligne** avec Zircolite 4.11.0 (18/18 alertes sur le jeu positif dont cet événement ; 0/7 sur le jeu négatif).
- Règle Wazuh 100100 : voir `docs/wazuh_rule_100100.md` pour la date, les versions, les commandes et les résultats confirmés dans le lab (`-enc` déclenche ; `-Encoding utf8` ne déclenche pas). Les autres variantes de préfixes et les autres règles ne sont **pas** marquées « testé dans le lab ».
- Raccourci `/ad` de `net user` et règle Wazuh `100102` : voir `docs/net_user_ad_discovery.md` et `docs/wazuh_rule_100102.md` (création par `/ad` confirmée, `/active:no` et `/delete` non détectés, événement réel `REDACTED` rejoué hors ligne : 7/7 positif, 0/5 négatif). Seule la règle Wazuh `100102` est « testée dans le lab » ; la règle Sigma reste « testé hors ligne ».

## Prochaine étape
Les 3 cas v1 ont leurs règles Sigma évaluées hors ligne et leurs règles Wazuh (`100100`, `100101`, `100102`) confirmées dans le lab pour les commandes documentées. Explorer les limites restantes ou préparer les étapes ultérieures (v2/v3) si souhaité.
