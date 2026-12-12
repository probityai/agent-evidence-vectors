# UIBC crosswalk

UIBC seals a record so later checks give the same verdict. This page maps
UIBC verdict words onto corpora in this repository. All twelve vectors-*
names resolve in corpora/REGISTRY.toml on main.

| Corpus | Mapping |
|---|---|
| [vectors-evidence-state](../corpora/vectors-evidence-state/README.md) | Systematic evidence state ES0-ES8. No PASS, FAIL or INCONCLUSIVE here; no verdict mapping claimed. |
| [vectors-done-receipt](../corpora/vectors-done-receipt/README.md) | PASS = supported, FAIL = contradicted, INCONCLUSIVE = not_established. BLOCKED, SKIP and ERROR have no counterpart. |

Corrections welcome; written from the outside.

Signed-off-by: Xinghua Zhao <zhaoxinghua09@gmail.com>
