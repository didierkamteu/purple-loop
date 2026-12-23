# Lab Setup & Real Event Replacement

## Objectif
Remplacer les événements synthétiques par des événements réels capturés dans le lab Windows/Sysmon/Wazuh.

## Architecture du lab
- **Machine Windows de test** : Windows 10/11 avec Sysmon configuré (Event ID 1, 3, 7, 8, 10, 11, 12, 13, 15, 17, 18, 19, 20, 22, 23, 24, 25)
- **Serveur Wazuh** : Collecte les logs Sysmon via agent Wazuh
- **Isolation** : Réseau isolé, pas d'accès Internet

## Étapes

### 1. Installation Sysmon
- Télécharger Sysmon depuis Microsoft Sysinternals
- Configurer avec `sysmon-config.xml` (fournir dans `docs/sysmon-config.xml`)
- Installer : `sysmon64.exe -accepteula -i sysmon-config.xml`

### 2. Installation Wazuh Agent
- Installer l'agent Wazuh sur la machine Windows
- Configurer pour forwarder vers le serveur Wazuh manager
- Vérifier la connectivité

### 3. Rejouer les actions de test
Pour chaque cas d'usage (PowerShell encodé, tâche planifiée, compte local) :
1. Exécuter l'action bénigne sur la machine Windows
2. Attendre la collecte dans Wazuh
3. Extraire les événements Sysmon (Event ID 1) via l'API Wazuh ou l'interface
4. Nettoyer les données sensibles (hostname, username, IP, chemins utilisateur)
5. Sauvegarder au format JSON dans `tests/<cas>/positive/real_events.json` et `tests/<cas>/negative/real_events.json`

### 4. Nettoyage des logs
Remplacer systématiquement :
- `Computer` → `LAB-WIN-01` (fixe)
- `User` → `labuser`
- IPs privées → `10.0.0.x`
- Chemins utilisateurs → `C:\\Users\\labuser\\...`
- Hostnames dans CommandLine → `LAB-WIN-01`

### 5. Validation
- Relancer la CI avec les événements réels
- Vérifier que les détections fonctionnent
- Marquer dans la documentation : « testé dans le lab » pour ces cas

## Statut des événements
| Cas d'usage | Synthétique | Réel (lab) | Évaluation hors ligne (Zircolite/CI) | Testé dans le lab (Wazuh) |
|-------------|-------------|------------|--------------------------------------|---------------------------|
| PowerShell encodé (T1059.001) | ✅ | ✅ (1 événement, anonymisé) | ✅ testé hors ligne | ⬜ non testé |
| Tâche planifiée (T1053.005) | ⬜ | ⬜ | ⬜ non testé | ⬜ non testé |
| Compte local (T1136.001) | ⬜ | ⬜ | ⬜ non testé | ⬜ non testé |

Note : l’événement réel PowerShell encodé a été capturé dans le lab (Sysmon Event ID 1), anonymisé (hostname/utilisateur/chemins neutralisés), puis ajouté aux tests positifs. Il est **évalué hors ligne** avec Zircolite dans la CI (et vérifié localement avec Zircolite 4.11.0 : 18/18 alertes sur le jeu positif, dont l’événement du lab ; 0/7 sur le jeu négatif). La règle Wazuh correspondante n’est **pas testée** (non écrite/vérifiée dans le lab à ce stade).

## Prochaine étape
Après validation du lab : créer les règles Sigma pour T1053.005 et T1136.001 avec leurs tests.