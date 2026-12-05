# Résultats des captures et tests SQLi

- Date : 2026-12-04 15:14:44
- Cibles fixes : `http://127.0.0.1:8081` et `http://127.0.0.1:8082` uniquement
- Les captures correspondantes sont enregistrées dans ce dossier.

| Test | Payload | Résultat vulnérable | Résultat sécurisé | Temps vulnérable / sécurisé |
|---|---|---|---|---|
| 01 — Contournement d’authentification | `' OR '1'='1' -- ` | PASS — connexion acceptée | PASS — connexion refusée | 0.10 s / 0.10 s |
| 02 — Error-based (apostrophe) | `'` | PASS — erreur et requête affichées | PASS — aucun détail SQL révélé | 0.10 s / 0.10 s |
| 03 — UNION-based (3 colonnes) | `%' UNION SELECT 'UNION_OK', 'preuve', 0 -- ` | PASS — ligne UNION retournée | PASS — aucune ligne UNION | 0.10 s / 0.13 s |
| 04 — Boolean-based (vrai) | `' AND 1=1 -- ` | PASS — 3 produit(s) retourné(s) | PASS — 0 produit(s), entrée sans effet SQL | 0.13 s / 0.10 s |
| 04 — Boolean-based (faux) | `' AND 1=2 -- ` | PASS — 0 produit(s) retourné(s) | PASS — 0 produit(s), entrée sans effet SQL | 0.12 s / 0.10 s |
| 05 — Time-based (SLEEP contrôlé) | `x' OR (name='Clavier' AND SLEEP(5)) -- ` | PASS — 5.11 s (délai SQL observé) | PASS — 0.16 s (sans délai SQL) | 5.11 s / 0.16 s |
| 06 — Non-régression (connexion) | `username=demo ; password=password` | PASS — connexion acceptée | PASS — connexion acceptée | 0.10 s / 0.27 s |
| 07 — Non-régression (recherche) | `Clavier` | PASS — Clavier trouvé | PASS — Clavier trouvé | 0.11 s / 0.10 s |

**Bilan : PASS**
