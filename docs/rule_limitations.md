# Limites connues de la règle `rules/sigma/powershell_encoded.yml`

Règle : **PowerShell Encoded Command** (`593740e2-6d2c-4f81-9b16-4328823126e0`, T1059.001, `process_creation/windows`).

Expression actuelle : `\s[-/–—―](ec|e(n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?)\s+["'']?[A-Za-z0-9+/=]{8,}`

## Limites actuelles

1. **Formes sans espace après le préfixe non détectées**
   - `powershell.exe -encVwBy...` ou `-enc"base64"` : la regex exige `\s+` après le préfixe, donc pas de détection.

2. **Préfixes courts `-e`/`-ec` et argument ≥ 8 caractères de type Base64**
   - Le filtre ne valide pas le Base64 : tout argument d'au moins 8 caractères composé de `[A-Za-z0-9+/=]` (éventuellement entre guillemets) déclenche, y compris un mot légitime après `-e`.
   - Conséquence assumée et documentée dans `falsepositives` ; le test négatif `powershell.exe -e short` vérifie qu'un argument trop court ne déclenche pas.

3. **Pas de validation du contenu Base64**
   - La règle ne décode pas l'argument : `-enc notbase64` (9 caractères dans l'alphabet autorisé) déclenche.

4. **`Image|endswith` uniquement**
   - Couvre tout chemin se terminant par `\powershell.exe` ou `\pwsh.exe` (y compris un chemin complet entre guillemets, présent dans les tests positifs), mais dépend de la configuration Sysmon : pas de vérification de `OriginalFileName`.

5. **Exécutable renommé**
   - Une copie renommée de `powershell.exe` (ex. `C:\Tools\myscript.exe`) échappe à la règle. Mitigation possible : sélection complémentaire sur `OriginalFileName` (Sysmon Event ID 1).

6. **Préfixe sans séparateur initial ou précédé d'un autre texte**
   - La regex exige un espace avant `-`/`/` puis le préfixe et un espace après : les formes avec caractères insérés dans le préfixe ou sans espace ne sont pas couvertes.

7. **`product: windows`**
   - La règle ne s'applique pas aux logs Linux/macOS (PowerShell Core sur ces systèmes est hors périmètre v1).

8. **Exécution via wrappers sans nouvelle création de processus PowerShell**
   - Si un `.bat`/`.cmd` lance `powershell.exe -enc ...`, l'Event ID 1 de `powershell.exe` est émis et la règle déclenche.
   - En revanche un code PowerShell qui décode une chaîne en mémoire (`[Convert]::FromBase64String`, `ScriptBlock`) sans créer de processus `powershell.exe` avec le commutateur n'est pas couvert.

9. **Aucun taux de faux positifs ni de couverture globale annoncé**
   - Seuls les jeux de tests hors ligne et les commandes confirmées dans le lab sont rapportés.

## État réel des tests hors ligne (Zircolite 4.11.0)

- **18 positifs / 18 détections** (`positive_exact: 18` dans `tests/manifest.json`) :
  - 15 préfixes avec tiret : `-e`, `-ec`, `-en`, `-enc`, `-enco`, `-encod`, `-encode`, `-encoded`, `-encodedc`, `-encodedco`, `-encodedcom`, `-encodedcomm`, `-encodedcomma`, `-encodedcomman`, `-encodedcommand` ;
  - `pwsh.exe -enc ...` ;
  - variante slash `/enc ...` ;
  - chemin complet guilleté `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -enc ...` ;
  - 1 événement Sysmon Event ID 1 réel anonymisé du lab (2026-12-23).
- **7 négatifs / 0 alerte** (`negative_max: 0`) :
  - `powershell.exe -ExecutionPolicy Bypass -File script.ps1` ;
  - `otherapp.exe -e file.txt`, `cmd.exe /c echo hello` ;
  - `powershell.exe -Command "Out-File b.txt -Encoding utf8"` (faux positif `-Encoding` éliminé) ;
  - `powershell.exe -Command "Set-Service x -Enabled \$true"` ;
  - `powershell.exe -File C:/dev/env/a.ps1` ;
  - `powershell.exe -e short`.

## État dans le lab

- **Règle Wazuh `100100`** : testée dans le lab le 2026-12-26 sur Wazuh 4.14.12 (`-enc` déclenche ; `-Encoding utf8` ne déclenche pas). Voir `docs/wazuh_rule_100100.md`.
- **Règle Sigma** : « testé hors ligne » uniquement (l'événement réel du lab est rejoué depuis un fichier JSON).
- **Non testés dans le lab** : exécutable renommé, arguments entre guillemets, variantes de casse et les autres limites ci-dessus.
