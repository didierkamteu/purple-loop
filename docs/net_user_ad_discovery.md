# Découverte lab — raccourci `/ad` de `net user` (T1136.001)

## Contexte

| Élément | Valeur |
|---------|--------|
| Date de la vérification | 2026-12-26 |
| Observation confirmée dans le lab | `net user X <mdp> /ad` **crée bien le compte local** |
| Aucune donnée sensible | Le mot de passe n'est ni consigné ni stocké dans le dépôt ; les tests utilisent `*` (prompt) |
| Portée du statut | **Comportement de la commande vérifié dans le lab** ; la règle Sigma reste « testé hors ligne » et la règle Wazuh T1136.001 reste « non testé » |

La documentation Microsoft de `net user` décrit le commutateur long `/add`. Le raccourci `/ad` est accepté par `net.exe`/`net1.exe` et produit la même création de compte. Ce comportement a été constaté dans le lab, pas seulement déduit de la documentation.

## Faille révélée par le test

La première version de `rules/sigma/net_user_add.yml` utilisait :

```yaml
CommandLine|re|i: 'net1(\.exe)?"?\s+users?\s+.*\s"?[-/–—―]add\b'
```

`add\b` exigeait le mot complet `add` : le raccourci `/ad` échappait à la détection, donc à une vraie création de compte.

Pour que l'historique Git montre la faille puis sa résolution, deux commits ont été faits dans cet ordre :
1. `68803a7` — **test** : ajout du positif `net1  user LabShort * /ad` (`positive_exact: 6` dans `tests/manifest.json`) et du négatif `net1.exe user LabTest /active:no`. À ce commit, la CI échoue avec **5/6** positifs (l'événement `/ad` manqué) et **0/5** négatifs, vérifié localement avec Zircolite 4.11.0.
2. Commit de correction — **rule** : `add\b` → `add?\b`, puis documentation.

## Correction et justification technique

Expression retenue dans `rules/sigma/net_user_add.yml` :

```yaml
CommandLine|re|i: 'net1(\.exe)?"?\s+users?\s+.*\s"?[-/–—―]add?\b'
```

- `add?` rend le second `d` optionnel : `/add` **et** `/ad` sont couverts (insensible à la casse).
- Le `\b` final reste indispensable : il exige une frontière de mot après `add`/`ad`, ce qui **empêche** la confusion avec `/active:no` (`ad` n'est pas suivi d'une frontière de mot dans `active`). Le test négatif `net1.exe user LabTest /active:no` verrouille ce comportement en CI.
- Aucun filtre d'exclusion large n'est introduit (voir `docs/net_user_limitations.md`).

## Vérification après correction (Zircolite 4.11.0, hors ligne)

`sigma check rules/sigma/*.yml` → 0 erreur / 0 issue.  
`python scripts/run_tests.py` → **All 3 case(s) passed** :
- `powershell_encoded` : 18/18 positifs, 0/7 négatifs ;
- `schtasks_create` : 5/5 positifs, 0/4 négatifs ;
- `net_user_add` : **6/6 positifs** (dont `/ad`), **0/5 négatifs** (dont `/active:no`).

## Ce qui reste non testé

- La règle Sigma `net_user_add.yml` n'a **pas** été testée sur une collecte Sysmon réelle : elle est « testé hors ligne » uniquement (l'événement `/ad` ajouté aux tests est synthétique, construit à partir du comportement de commande confirmé dans le lab).
- Aucune règle Wazuh T1136.001 n'est écrite ni vérifiée : « non testé ».
- Les autres raccourcis possibles (`/a`, insertions de guillemets, substitutions Unicode documentées par ArgFuscator) ne sont pas couverts ni confirmés dans le lab.
