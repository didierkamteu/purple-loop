# Limites connues de la règle `rules/sigma/net_user_add.yml`

Règle : **Local User Account Creation via net user** (`6864d70d-3e09-4a52-af7f-3d89a6ac84c1`, T1136.001, `process_creation/windows`).

## Limites demandées

1. **`/domain` non filtré (T1136.002)**
   - La règle ne contient **aucun** filtre d'exclusion sur `/domain` : une création de compte de domaine (`net1.exe user LabDomain * /add /domain`, T1136.002) déclenche aussi l'alerte, et figure volontairement dans `falsepositives`.
   - Choix : ne pas introduire de filtre large susceptible de masquer une vraie création locale (par ex. si un paramètre comme `/comment:"test /domain"` contient la chaîne `/domain`). Le test positif n° 5 (`/comment:"test /domain"`) vérifie explicitement qu'un tel contenu ne supprime pas la détection.
   - Incidence : la règle couvre T1136.001 et déclenche aussi sur T1136.002 ; pas de séparation entre comptes locaux et comptes de domaine à ce stade.

2. **Création par PowerShell `New-LocalUser`**
   - `New-LocalUser`, `Set-LocalUser`, `Add-LocalGroupMember` ou appel de `net user ... /add` depuis PowerShell produisent un Event ID 1 avec `Image` = `powershell.exe`/`pwsh.exe`, pas `net1.exe` → non détecté par cette règle (règle dédiée ou corrélation avec Event ID 4720 nécessaire).

3. **Interface graphique**
   - Gestion de l'ordinateur, `lusrmgr.msc`, `mmc.exe` (Utilisateurs et groupes locaux) : aucun `net1.exe`, non détecté.

4. **API / SAM / WMI**
   - Appels directs à `NetUserAdd` (DLL), COM/WMI ou création via un outil tiers utilisant l'API Windows : pas de ligne de commande `net1 ... /add`, non détecté sans corrélation avec l'Event ID 4720 du journal Security.

5. **Exécutable renommé**
   - Le filtre porte sur `Image|endswith: '\net1.exe'` uniquement, sans vérification de `OriginalFileName`. Une copie renommée de `net1.exe` échappe à la règle.

## Autres limites

6. **Forme de la regex sur `net1`**
   - La regex `net1(\.exe)?"?\s+users?\s+.*\s"?[-/–—―]add?\b` n'est **pas ancrée** au début de `CommandLine` : elle recherche le jeton `net1` (avec `.exe` et `"` optionnels) suivi de `user`/`users` ; `add?` couvre `/add` et le raccourci `/ad` (voir `docs/net_user_ad_discovery.md`).
   - Les chemins complets (guilletés ou non) sont donc couverts : l'événement réel du lab `C:\WINDOWS\system32\net1 user pltest3 REDACTED /ad` a été détecté hors ligne par Zircolite 4.11.0 (7/7).
   - Limite résiduelle : une invocation sans le jeton `net1` dans `CommandLine`, ou avec des caractères insérés à l'intérieur de `net1`/`user`, échappe à la regex.

7. **Dépendance à la délégation `net.exe` → `net1.exe`**
   - Cibler uniquement `net1.exe` évite deux alertes pour une seule action (`net.exe` parent + `net1.exe` enfant) ; le test négatif n° 4 (`net.exe` parent avec `/add`) verrouille cette déduplication en CI.
   - Contrepartie : si l'événement `net1.exe` est absent (filtrage Sysmon ou comportement différent d'une version Windows), aucune alerte n'est émise.

8. **Obfuscation `net`/`net1`**
   - Le raccourci `/ad` est désormais couvert après vérification dans le lab de la création effective d'un compte par `net user X <mdp> /ad` (2026-12-26, voir `docs/net_user_ad_discovery.md`). Le commit `68803a7` montre l'échec du test `/ad` avec la regex précédente `add\b`, corrigée depuis par `add?\b` sans confondre `/active:no` (test négatif dédié).
   - Les recherches publiques (Wietzebeukema / ArgFuscator sur Windows 11 23H2) montrent d'autres formes acceptées par `net`/`net1` : raccourcis plus courts (`/a`), insertion de guillemets dans les options et substitutions Unicode. Ces formes restent **non couvertes** par la regex v1 et **non testées dans le lab**.
   - `users?` couvre `user` et `users` (alias documenté `net users`), pas d'autres alias ou fautes de frappe.

9. **Aucun mot de passe dans le dépôt**
   - Les tests utilisent `*` (prompt de mot de passe, syntaxe officielle `net user <nom> * /add`) : aucune valeur de mot de passe réelle ni fictive n'est stockée.
   - Pas de jugement sur l'intention : les scripts légitimes de provisionnement déclenchent l'alerte (`falsepositives`). Aucun taux de faux positifs ni de couverture globale n'est annoncé.

## État des tests

- **Testé hors ligne** (Zircolite 4.11.0, `python scripts/run_tests.py`) : `net_user_add` positif **7/7** (`positive_exact: 7` : 6 synthétiques dont `/ad` + 1 événement réel anonymisé du lab), négatif **0/5** (`negative_max: 0`, dont `/active:no`). Cas 1 (`18/18`, `0/7`) et cas 2 (`5/5`, `0/4`) non régressés.
- **Vérifié dans le lab (comportement de la commande uniquement)** : `net user X <mdp> /ad` crée le compte (2026-12-26) ; aucun mot de passe n'est stocké dans le dépôt. Voir `docs/net_user_ad_discovery.md`.
- **Testé dans le lab (Wazuh)** : **règle 100102 uniquement**, le 2026-12-26 sur Wazuh 4.14.12, pour les 3 commandes confirmées (`/ad` positif ; `/active:no` et `/delete` négatifs). Voir `docs/wazuh_rule_100102.md`. La règle Sigma `net_user_add.yml` reste « testé hors ligne » (l'événement réel est rejoué depuis un fichier JSON) ; les limites ci-dessus ne sont **pas** testées dans le lab.
