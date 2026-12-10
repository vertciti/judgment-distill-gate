# Gate self-check list (mapped to SPEC K1–K8)

- [ ] K1 — Every card carries a demonstration pointer (`record_id`
      and/or a SHA-256 `text_hash`); a card without one is not created.
- [ ] K2 — Versions are semantic and only move up; every change leaves
      an audit entry naming who changed what; earlier versions stay
      reachable through rollback.
- [ ] K3 — New and revised cards are drafts. Without a named human
      sign-off a card can neither activate nor be invoked, and status
      cannot be edited from outside the gate.
- [ ] K4 — Every outward action declares its send gate and
      `holds_sending_rights: false`; invocation returns sends as
      pending, never executed; no send path exists in the code.
- [ ] K5 — `applies_to` and `does_not_apply_to` are both stated and
      non-empty, and are re-checked at sign-off and activation.
- [ ] K6 — Every rule points at its evidence in the demonstration or
      is marked heuristic; a heuristic rule alone cannot trigger an
      outward action.
- [ ] K7 — Revocation needs a named actor and a reason, disables the
      card in full, and leaves an audit entry; the inventory and the
      cards in use read back on demand.
- [ ] K8 — The reference implementation uses one synthetic card only:
      no real client data, no accounts, no external sends.
