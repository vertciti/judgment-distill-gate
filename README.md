# judgment-distill-gate

Judgment distill cards: capture an expert's judgment once as a versioned, audited card any agent can reuse — activation and sending always stay behind a human sign-off gate.

The best person for a judgment does it once, on the record; after that,
every client gets handled to their standard. That is the promise of a
distilled card, and also its hazard: a card is reused authority. So a
card without a pointer to the demonstration it came from is never
created, a new or revised card is a **draft** until a named human signs
it off, rules without evidence are marked heuristic and cannot trigger
an outward action alone, and the card itself holds **no sending
rights** — anything it wants sent leaves as pending behind a send gate.
Revocation disables a card in full, and the standards in use right now
can always be read back.

## Quickstart

Requires Python 3.10 or newer. The reference implementation and the demo
use the standard library only; pytest is the sole development dependency.

```bash
git clone https://github.com/vertciti/judgment-distill-gate.git
cd judgment-distill-gate
python3 examples/run_demo.py
```

That runs the full demo end to end — draft, refused before sign-off,
sign-off, activation, a heuristic refused on its own, a send left
pending, revocation — and writes its audit lines locally. CI is not
wired up yet — there is no workflow in this repository and no badge to
read. The 21 tests are run locally (21 passed, 2026-12-11). To run
the tests:

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q
```

There is no package to install yet: this is a specification with a
reference implementation, meant to be read, run, and adapted. Import
`gate.distill_gate` from a checkout, as the example below does.

## Demo (real run output)

```
== judgment-distill-gate demo (synthetic card) ==
created dealdesk-screening-example v1.0.0 status=draft source=demo-synthetic-screening-001
invoke before sign-off refused: card dealdesk-screening-example is draft: only an active, signed-off card may be invoked (K3)
activate before sign-off refused: card dealdesk-screening-example cannot activate from draft: human sign-off comes first (K3)
signed off by Jiahui Miao; status=active
heuristic alone refused: outward action send-screening-summary refused: heuristic rule(s) R3 cannot trigger it alone (K6)
invoked rules R2, R3 -> flag: low yield, reviewer decides; note: photos look staged
outward send-screening-summary: pending_send_gate (gate=send_gate, executed=False, card holds sending rights=False)
cards in use: [{'card_id': 'dealdesk-screening-example', 'version': '1.0.0', 'status': 'active', 'signed_by': 'Jiahui Miao'}]
invoke after revocation refused: card dealdesk-screening-example is revoked: only an active, signed-off card may be invoked (K3)
cards in use after revocation: []
audit entries written: 5
```

Full output: `examples/demo-output.txt` (produced by `examples/run_demo.py`,
not hand-written). The demo card is synthetic — round, illustrative
thresholds, no real property, client or send behind it (SPEC K8).

## Human review commands

The gate is a library; the review surface is a handful of commands on
the registry:

```python
import json
from gate.distill_gate import DistillGate

gate = DistillGate("audit.jsonl")
card = gate.create_card(json.load(open("card.json")), actor="distillation")
# card.status == "draft": it cannot be invoked or activated yet
gate.sign_off(card.card_id, signer="name")       # a named human, always
gate.activate(card.card_id, actor="name")
result = gate.invoke(card.card_id, ["R2"])       # outcomes; sends pending
gate.active_cards()                              # standards in use, now
gate.revoke(card.card_id, actor="name", reason="required")
```

Signing off a card never pre-approves a send. Outward actions come back
as `pending_send_gate`, `executed: false`, for the send gate and the
human behind it to decide (SPEC K4). A revision is a new draft version
and must be signed again; the earlier sign-off does not carry over.

## Layout

- `SPEC.md` — the card-manifest specification (K1–K8)
- `CHECKLIST.md` — gate self-check list mapped to K1–K8
- `gate/distill_gate.py` — reference implementation
- `schema/card-manifest.schema.json` — manifest JSON Schema
- `examples/` — synthetic screening card, runner and real output
- `tests/` — K1/K3/K4/K7 key-path tests, with K2/K5/K6 underneath

MIT license.

---

Jiahui Miao — Participates in 3GPP working on 6G core network standards; founder of vertciti, building [N=1 personal AI infrastructure](https://vertciti.com/en/answers/n1-personal-ai/).
