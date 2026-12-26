# Limites connues de la règle `rules/sigma/schtasks_create.yml`

Règle : **Scheduled Task Creation via schtasks.exe** (`8ce0e18e-9742-4502-bd90-d233b1217aeb`, T1053.005, `process_creation/windows`).

## Limites de couverture demandées

1. **Verbe `/change` non couvert**
   - `schtasks.exe /change /tn "<nom>" /tr "<commande>"` modifie une tâche existante (et peut servir à la persistance en remplaçant l'action exécutée), mais ne déclenche pas cette règle volontairement centrée sur `/create`.
   - Une détection dédiée à `/change` serait nécessaire ; à ce stade, `/change` n'est pas testé en négatif dans ce jeu (liste des négatifs : `/delete`, `/query`, `/create /?`, autre programme avec `/create`).

2. **Création par PowerShell**
   - Cmdlets `Register-ScheduledTask`, `New-ScheduledTaskAction`, `New-ScheduledTaskTrigger`, `Set-ScheduledTask`, `Register-ScheduledJob`, ou appel de `schtasks.exe /create` depuis un script PowerShell : l'événement Sysmon Event ID 1 porte `Image` = `powershell.exe` (ou `pwsh.exe`), pas `schtasks.exe`.
   - La règle ne déclenche donc pas ; il faudrait une règle distincte sur `CommandLine`/`ScriptBlock` ou corréler avec le journal Task Scheduler (Event ID 4698).

3. **Création par l'interface graphique**
   - Planificateur de tâches Windows (`taskschd.msc`, `mmc.exe`), assistant « Créer une tâche » : aucun processus `schtasks.exe` avec `/create`, non détecté.

4. **Création par API / COM**
   - Interface `TaskScheduler` via COM (`taskschd.dll`) depuis un binaire tiers (PowerShell, script, exécutable) : pas de ligne de commande `schtasks.exe /create`, non détecté sans corrélation avec Event ID 4698 ou le journal opérationnel Task Scheduler.

5. **Exécutable renommé**
   - Le filtre porte sur `Image|endswith: '\schtasks.exe'` uniquement, sans vérification de `OriginalFileName`.
   - Une copie renommée de `schtasks.exe` (ex. `C:\Lab\tool.exe`) échappe à la règle. Mitigation possible : ajouter une sélection sur `OriginalFileName` si la configuration Sysmon l'expose.

## Autres limites

6. **Filtre d'aide ancré en fin de ligne**
   - `filter_help` exclut `\s"?[-/–—―]create"?\s+"?[-/–—―]\?"?\s*$`, c'est-à-dire uniquement `/create /?` (ou variantes entre guillemets) en fin de commande.
   - Conséquence voulue : une URL contenant `/?` dans `/tr` (ex. `/tr "http://LAB-WIN-01/lab/?id=1"`) **ne** déclenche **pas** le filtre et reste détectée (test positif n° 4).
   - Limite : une ligne contenant à la fois une vraie création et `/?` terminal serait exclue à tort.

7. **Guillemets autour du paramètre**
   - `\s"?[-/–—―]create\b` couvre `/create`, `/CREATE`, `"/create"` et `-create`/tirets Unicode, mais pas un espacement interne au mot (`"/ create"`) ni une insertion de caractères dans le paramètre.

8. **Wrappers et chaîne de processus**
   - Si `schtasks.exe /create` est lancé depuis un `.bat`/`.cmd`, l'événement `schtasks.exe` existe toujours et déclenche ; en revanche un lanceur qui crée la tâche sans passer par `schtasks.exe` (cf. limites 2, 3, 4) n'est pas couvert.

9. **Pas d'évaluation de `/tr` ni de `/sc`**
   - Toute création via `schtasks.exe` déclenche, y compris les créations administratives légitimes ; l'argument `/xml` est couvert sans exigence de `/sc`/`/tn` (syntaxe officielle Microsoft).
   - Aucun taux de faux positifs ni de couverture globale n'est annoncé.

10. **Création distante (`/s`)**
    - L'Event ID 1 est émis sur la machine qui exécute `schtasks.exe`, pas sur la machine cible ; la corrélation avec les événements Task Scheduler de la cible est hors périmètre v1.

## État des tests et événement réel attendu

- **Testé hors ligne** (Zircolite 4.11.0, `python scripts/run_tests.py`) :
  - `schtasks_create` : 4 positifs synthétiques → **4/4 détections** (`positive_exact: 4`), 4 négatifs → **0/4** (`negative_max: 0`).
  - `powershell_encoded` (cas 1) : **18/18** positifs, **0/7** négatifs — non régressé.
- **Événement réel du lab** : **pas encore fourni**. Lorsqu'il sera ajouté à `tests/schtasks_create/positive/events.json`, la valeur `positive_exact` dans `tests/manifest.json` devra être augmentée du nombre d'événements réels ajoutés (4 → 5 pour un seul événement) et l'évaluation hors ligne relancée.
- **Testé dans le lab (Wazuh)** : **non testé**. Aucune règle Wazuh pour T1053.005 n'est écrite ni vérifiée ; ne pas marquer ce cas « testé dans le lab » avant confirmation d'un rejeu bénin (avec nettoyage de la tâche créée, par ex. `schtasks.exe /delete /tn "<nom>" /f`).
