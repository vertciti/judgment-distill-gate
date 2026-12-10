# SPEC — Judgment Distill Card

## 1. What a card is

The best person for a judgment does it once, on the record. That
demonstration is distilled into a card: the rules they actually applied,
where in the demonstration each rule came from, where the card applies
and where it does not. Other agents then work to that standard instead
of improvising their own — but a card is reused authority, so it is
gated like authority. Nothing a card produces goes out before a human
has signed the card off, and no card ever sends anything itself.

## 2. Card manifest

Fields (JSON Schema: `schema/card-manifest.schema.json`):

| Field | Meaning |
|---|---|
| `card_id` | Stable identity; a different demonstration is a different card |
| `title` | Human-readable one line |
| `version` | Semantic version, `MAJOR.MINOR.PATCH` (K2) |
| `source` | Demonstration pointer: `record_id` and/or `text_hash` (SHA-256), plus who demonstrated (K1) |
| `applicability` | `applies_to` and `does_not_apply_to`, both non-empty (K5) |
| `rules` | Judgment rules: `id`, `statement`, `outcome`, and an `evidence_pointer` into the demonstration — or `heuristic: true` (K6); a rule may name one `outward_action` |
| `outward_actions` | Sends/submissions the card may call for, each with its send-gate declaration (K4) |

Status is not a manifest field. A manifest that claims one is ignored:
every card enters as a draft, and status moves only through the gate.

## 3. State machine

```
draft -> signed -> active -> revoked
  ^        |         |
  +--------+---------+   revision or rollback: back to draft, sign again
```

- **draft** — created or revised. Cannot be invoked, cannot activate (K3).
- **signed** — a named human has read it and signed it off. Still cannot
  be invoked; activation is a separate, deliberate step.
- **active** — in use. Invocation applies its rules and returns outcomes.
- **revoked** — disabled in full by a named actor, with a reason. No
  partial revocation, no way back through this gate; a replacement is a
  new card (K7).

A revision never inherits the earlier sign-off. Changing the rules,
the boundaries or the outward actions produces a new draft version that
a human signs again, however small the change looks.

## 4. Provenance and evidence (K1, K6)

No source pointer, no card: creation refuses a manifest whose `source`
carries neither a demonstration `record_id` nor a `text_hash`, and a
hash that is not a SHA-256 digest is refused rather than stored.

The same discipline runs rule by rule. Each rule points at the segment
of the demonstration it was distilled from, or admits what it is with
`heuristic: true`. Heuristics are allowed to inform a judgment; they
are not allowed to cause one to leave the building. An outward action
whose only applied triggers are heuristic rules is refused at
invocation time, not merely discouraged in documentation.

## 5. Sending rights (K4)

A card holds no sending rights, and the reference implementation has no
send path to misuse. Every outward action a card names must declare its
send gate up front:

```json
"send_gate": {"required": true, "gate": "send_gate",
              "holds_sending_rights": false}
```

A manifest missing that declaration — or claiming
`holds_sending_rights: true` — is refused at creation, and a rule may
only trigger an outward action the card has declared this way.
Invocation returns such actions as `pending_send_gate`, `executed:
false`. What happens next belongs to the send gate and the human behind
it; signing off a card never pre-approves a send.

## 6. Versioning and audit (K2, K7)

Every change is a semantic-version bump above the current version, with
an audit entry naming who changed what and when. Identity, provenance
and status are not revisable fields. Earlier versions stay on record
and rollback restores their content — as a draft, because reachable is
not the same as re-approved.

Creation, sign-off, activation, invocation, revision, rollback and
revocation each append one audit entry (`audit_id`, timestamp, card,
version, event, actor, detail, resulting status); with an audit path
configured the entries mirror to append-only JSONL. The full inventory
and the cards actually in use can be read back at any time, so "which
standards are our agents working to right now" always has an answer.

## 7. Applicability boundaries (K5)

A distilled judgment is only as good as its edges. `applies_to` and
`does_not_apply_to` are both required and both non-empty; a card that
cannot say where it stops does not get created, let alone activated.
The manifest is re-validated at sign-off and activation, so boundaries
cannot be hollowed out between draft and use.

## 8. Reference implementation boundary (K8)

The reference implementation demonstrates the gate on one synthetic
card — a first-pass property screening judgment with round, illustrative
thresholds that are nobody's operating criteria. It reads no real
client data, connects to no account, and sends nothing externally.
This is a specification with a reference implementation: read it, run
it, adapt the registry to your own storage, and keep the gates.

## 9. K1–K8 mapping

| Clause | Where satisfied |
|---|---|
| K1 source pointer | §4; `validate_manifest` refuses a card without `record_id`/`text_hash` |
| K2 version + audit | §6; semantic versions, audit entries, `rollback()` |
| K3 activation gate | §3; draft by default, `sign_off()` before `activate()` or `invoke()` |
| K4 sending rights | §5; send-gate declaration required, sends return pending, no send path |
| K5 boundaries | §7; both applicability lists required, re-checked at sign-off |
| K6 evidence per rule | §4; `evidence_pointer` or `heuristic`, heuristics never trigger outward actions alone |
| K7 revocation + inventory | §3, §6; `revoke()` disables in full, `inventory()` / `active_cards()` read back |
| K8 implementation boundary | §8 |
