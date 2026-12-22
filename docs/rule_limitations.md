# Limites connues de la règle PowerShell Encoded Command

## Règle : `rules/sigma/powershell_encoded.yml`

### Limites actuelles

1. **Pas de détection des formes sans espace après le préfixe**
   - `powershell.exe -encVwBy...` (sans espace) n'est pas détecté
   - PowerShell accepte `-enc"base64"` ou `-enc'base64'` — non couvert

2. **Faux positifs potentiels sur `-en` et `-ec`**
   - `-en` pourrait matcher d'autres paramètres légitimes (rare)
   - `-ec` est plus spécifique mais théoriquement possible dans d'autres contextes
   - Mitigation : le test négatif `otherapp.exe -e file.txt` ne déclenche pas (image différente)

3. **Pas de validation du contenu Base64**
   - La règle ne vérifie pas que l'argument après le préfixe est du Base64 valide
   - Tout texte après `-enc ` déclenche (ex: `powershell.exe -enc not_base64`)

4. **Sensible à la casse des chemins d'image**
   - Détection via `Image|endswith` : ne couvre pas les chemins non standards (ex: `C:\Tools\powershell.exe`)
   - Dépend de la configuration Sysmon (Image vs OriginalFileName)

5. **Ne couvre pas les appels via `.bat` / `.cmd` wrappers**
   - Si un batch appelle `powershell.exe -enc ...`, l'image parent est `cmd.exe`
   - Nécessiterait une règle de corrélation (ParentImage) ou une chaîne de détection distincte

6. **Pas de détection `-EncodedCommand` sans tiret initial dans la ligne complète**
   - Si la ligne contient `... -EncodedCommand ...` sans être au début — couvert (contains)
   - Mais `.../EncodedCommand ...` (slash sans espace) — non couvert par `/e ` pattern

7. **PowerShell Core (pwsh) sur Linux/macOS**
   - Règle limitée à `product: windows` — ne s'appliquera pas aux logs Linux

### Couverture des préfixes testée

| Préfixe | Testé | Détecté |
|---------|-------|---------|
| `-encodedcommand` | ✅ | ✅ |
| `-encodedcomman` | ✅ | ✅ |
| `-encodedcomma` | ✅ | ✅ |
| `-encodedcomm` | ✅ | ✅ |
| `-encodedcom` | ✅ | ✅ |
| `-encodedco` | ✅ | ✅ |
| `-encodedc` | ✅ | ✅ |
| `-encodin` | ✅ | ✅ |
| `-encodi` | ✅ | ✅ |
| `-encod` | ✅ | ✅ |
| `-enco` | ✅ | ✅ |
| `-enc` | ✅ | ✅ |
| `-en` | ✅ | ✅ |
| `-ec` | ✅ | ✅ |
| `-e ` | ✅ | ✅ |
| `/encodedcommand` | ✅ | ✅ |
| ... slash variants | ✅ | ✅ |
| `/e ` | ✅ | ✅ |

### Cas combinés testés
- `-ExecutionPolicy Bypass -enc ...` → ✅ Détecté (filtre retiré, préfixes spécifiques suffisent)
- `-enc` avec payload bénin `Write-Output test` → ✅

### À valider dans le lab réel
- Comportement avec arguments entre guillemets : `-enc "base64"`
- Chemins d'image non standards
- Événements Sysmon réels (vs JSON synthétique)