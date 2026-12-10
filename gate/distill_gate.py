"""Judgment distill gate (reference implementation).

An expert demonstrates a judgment once; that demonstration is distilled
into a versioned card other agents can reuse. Reuse is where the risk
moves, so the card itself is gated:

- no card exists without a pointer to the demonstration it came from (K1);
- every change is a semantic-version bump with an audit entry, and earlier
  versions stay reachable (K2);
- a new card is a draft, and only a named human sign-off can move it
  toward active use (K3);
- a card never holds sending rights: outward actions it names must carry
  a send-gate declaration and leave here as pending, never executed (K4);
- applicability and non-applicability are both stated (K5);
- every rule points at its evidence in the demonstration, or is marked
  heuristic -- and a heuristic never triggers an outward action on its
  own (K6);
- revocation disables the card in full, with an audit entry, and the
  inventory of cards in use can be read back at any time (K7).

The reference implementation works on synthetic examples only. It reads
no real client data and sends nothing anywhere (K8). Standard library
only.
"""

from __future__ import annotations

import copy
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

STATUSES = ("draft", "signed", "active", "revoked")
OUTWARD_KINDS = ("send", "submit")

_SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

# Fields a revision may change. Identity, provenance and status are not
# editable: a different demonstration is a different card, and status
# moves only through sign_off / activate / revoke.
REVISABLE_FIELDS = ("title", "applicability", "rules", "outward_actions")


def _parse_version(version: str) -> tuple[int, int, int]:
    if not isinstance(version, str) or not _SEMVER.match(version):
        raise ValueError(f"version must be semantic (MAJOR.MINOR.PATCH): {version!r} (K2)")
    major, minor, patch = version.split(".")
    return int(major), int(minor), int(patch)


def _non_empty(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate_manifest(manifest: dict) -> None:
    """Check a card manifest against K1, K2, K4, K5 and K6.

    Raises ValueError naming the clause that failed. Called on creation,
    on every revision, and again at sign-off, so a card cannot drift out
    of compliance between draft and activation.
    """
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    for key in ("card_id", "title"):
        if not _non_empty(manifest.get(key)):
            raise ValueError(f"{key} is required")

    # K1: a card without a demonstration pointer is not created at all.
    source = manifest.get("source") or {}
    record_id = source.get("record_id")
    text_hash = source.get("text_hash")
    if not _non_empty(record_id) and not _non_empty(text_hash):
        raise ValueError(
            "source pointer required: demonstration record_id and/or "
            "text_hash (K1)")
    if _non_empty(text_hash) and not _SHA256.match(text_hash):
        raise ValueError("source.text_hash must be a SHA-256 hex digest (K1)")

    # K2: semantic version, always present.
    _parse_version(manifest.get("version"))

    # K5: both sides of the boundary, stated explicitly.
    applicability = manifest.get("applicability") or {}
    for key in ("applies_to", "does_not_apply_to"):
        entries = applicability.get(key)
        if not isinstance(entries, list) or not any(_non_empty(e) for e in entries):
            raise ValueError(f"applicability.{key} must name at least one case (K5)")

    # K4: every outward action carries a send-gate declaration, and the
    # declaration states plainly that the card holds no sending rights.
    outward = manifest.get("outward_actions") or []
    if not isinstance(outward, list):
        raise ValueError("outward_actions must be a list")
    outward_ids = set()
    for action in outward:
        action_id = action.get("id")
        if not _non_empty(action_id) or action_id in outward_ids:
            raise ValueError("each outward action needs a unique id (K4)")
        outward_ids.add(action_id)
        if action.get("kind") not in OUTWARD_KINDS:
            raise ValueError(
                f"outward action {action_id}: kind must be one of "
                f"{OUTWARD_KINDS} (K4)")
        declaration = action.get("send_gate") or {}
        if declaration.get("required") is not True or not _non_empty(declaration.get("gate")):
            raise ValueError(
                f"outward action {action_id} must declare its send gate "
                f"(send_gate.required=true, send_gate.gate named) (K4)")
        if declaration.get("holds_sending_rights") is not False:
            raise ValueError(
                f"outward action {action_id}: a card holds no sending "
                f"rights (send_gate.holds_sending_rights=false) (K4)")

    # K6: evidence pointer per rule, or an honest heuristic marker.
    rules = manifest.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("a card needs at least one judgment rule (K6)")
    rule_ids = set()
    for rule in rules:
        rule_id = rule.get("id")
        if not _non_empty(rule_id) or rule_id in rule_ids:
            raise ValueError("each rule needs a unique id (K6)")
        rule_ids.add(rule_id)
        if not _non_empty(rule.get("statement")) or not _non_empty(rule.get("outcome")):
            raise ValueError(f"rule {rule_id} needs a statement and an outcome (K6)")
        if not _non_empty(rule.get("evidence_pointer")) and rule.get("heuristic") is not True:
            raise ValueError(
                f"rule {rule_id} has no evidence_pointer; mark it "
                f"heuristic=true or point at the demonstration (K6)")
        triggered = rule.get("outward_action")
        if triggered is not None and triggered not in outward_ids:
            raise ValueError(
                f"rule {rule_id} triggers undeclared outward action "
                f"{triggered!r} (K4)")


@dataclass
class Card:
    manifest: dict
    status: str = "draft"
    signed_by: str | None = None
    audit: list[dict] = field(default_factory=list)
    history: list[dict] = field(default_factory=list)

    @property
    def card_id(self) -> str:
        return self.manifest["card_id"]

    @property
    def version(self) -> str:
        return self.manifest["version"]


class DistillGate:
    """Card registry with sign-off, activation and revocation gates.

    Callers only ever receive deep copies of cards, so status cannot be
    edited from outside; it moves through the methods below or not at all.
    An optional JSONL path mirrors every audit entry to disk, append-only.
    """

    def __init__(self, audit_path: str | Path | None = None):
        self.audit_path = Path(audit_path) if audit_path else None
        self._cards: dict[str, Card] = {}

    # -- creation ---------------------------------------------------------
    def create_card(self, manifest: dict, *, actor: str) -> Card:
        """Register a distilled card. It starts as a draft, whatever the
        manifest claims (K3); a missing source pointer stops it here (K1)."""
        if not _non_empty(actor):
            raise ValueError("actor is required for the audit trail (K2)")
        manifest = copy.deepcopy(manifest)
        validate_manifest(manifest)
        if manifest["card_id"] in self._cards:
            raise ValueError(f"card {manifest['card_id']} already exists; revise it")
        manifest.pop("status", None)
        card = Card(manifest=manifest, status="draft")
        self._cards[card.card_id] = card
        self._record(card, event="created", actor=actor,
                     detail=f"draft {card.version} distilled from demonstration")
        return copy.deepcopy(card)

    # -- human sign-off and activation (K3) -------------------------------
    def sign_off(self, card_id: str, *, signer: str) -> Card:
        card = self._require(card_id)
        if not _non_empty(signer):
            raise ValueError("sign-off needs a named human signer (K3)")
        if card.status != "draft":
            raise ValueError(f"card {card_id} is {card.status}, not draft")
        validate_manifest(card.manifest)
        card.status = "signed"
        card.signed_by = signer
        self._record(card, event="signed", actor=signer,
                     detail=f"{card.version} signed off")
        return copy.deepcopy(card)

    def activate(self, card_id: str, *, actor: str) -> Card:
        card = self._require(card_id)
        if card.status != "signed":
            raise PermissionError(
                f"card {card_id} cannot activate from {card.status}: "
                f"human sign-off comes first (K3)")
        validate_manifest(card.manifest)
        card.status = "active"
        self._record(card, event="activated", actor=actor,
                     detail=f"{card.version} active (signed by {card.signed_by})")
        return copy.deepcopy(card)

    # -- use ----------------------------------------------------------------
    def invoke(self, card_id: str, rule_ids: list[str] | None = None) -> dict:
        """Apply an active card's judgment rules.

        Returns the outcomes plus any outward actions the applied rules
        call for -- as ``pending_send_gate``, never executed. This module
        has no send path at all (K4). An outward action whose only applied
        triggers are heuristic rules is refused outright (K6).
        """
        card = self._require(card_id)
        if card.status != "active":
            raise PermissionError(
                f"card {card_id} is {card.status}: only an active, "
                f"signed-off card may be invoked (K3)")
        rules = {r["id"]: r for r in card.manifest["rules"]}
        selected = list(rules) if rule_ids is None else list(rule_ids)
        unknown = [r for r in selected if r not in rules]
        if unknown:
            raise ValueError(f"unknown rule(s) for card {card_id}: {unknown}")
        if not selected:
            raise ValueError("invoke needs at least one rule")

        triggers: dict[str, list[dict]] = {}
        for rule_id in selected:
            action_id = rules[rule_id].get("outward_action")
            if action_id:
                triggers.setdefault(action_id, []).append(rules[rule_id])

        outward = {a["id"]: a for a in card.manifest.get("outward_actions") or []}
        pending = []
        for action_id, triggering in triggers.items():
            if all(r.get("heuristic") is True and not _non_empty(r.get("evidence_pointer"))
                   for r in triggering):
                names = ", ".join(r["id"] for r in triggering)
                raise PermissionError(
                    f"outward action {action_id} refused: heuristic "
                    f"rule(s) {names} cannot trigger it alone (K6)")
            action = outward[action_id]
            pending.append({
                "id": action_id,
                "kind": action["kind"],
                "status": "pending_send_gate",
                "executed": False,
                "send_gate": action["send_gate"]["gate"],
                "holds_sending_rights": False,
                "triggered_by": [r["id"] for r in triggering],
            })

        self._record(card, event="invoked", actor="agent",
                     detail="rules " + ", ".join(selected))
        return {
            "card_id": card_id,
            "version": card.version,
            "rules_applied": selected,
            "outcomes": {r: rules[r]["outcome"] for r in selected},
            "outward_actions": pending,
        }

    # -- revision and rollback (K2) -----------------------------------------
    def revise(self, card_id: str, changes: dict, *, actor: str,
               new_version: str, summary: str) -> Card:
        """Apply a change as a new semantic version, with an audit entry
        naming who changed what. A revision is a new draft: the earlier
        sign-off does not carry over, and the card must be signed again."""
        card = self._require(card_id)
        if card.status == "revoked":
            raise PermissionError(f"card {card_id} is revoked and stays disabled (K7)")
        if not _non_empty(actor) or not _non_empty(summary):
            raise ValueError("a revision needs an actor and a change summary (K2)")
        illegal = set(changes) - set(REVISABLE_FIELDS)
        if illegal:
            raise ValueError(f"not revisable: {sorted(illegal)}")
        if _parse_version(new_version) <= _parse_version(card.version):
            raise ValueError(
                f"new version {new_version} must be above {card.version} (K2)")
        candidate = copy.deepcopy(card.manifest)
        candidate.update(copy.deepcopy(changes))
        candidate["version"] = new_version
        validate_manifest(candidate)
        card.history.append(copy.deepcopy(card.manifest))
        card.manifest = candidate
        card.status = "draft"
        card.signed_by = None
        self._record(card, event="revised", actor=actor, detail=summary)
        return copy.deepcopy(card)

    def rollback(self, card_id: str, version: str, *, actor: str) -> Card:
        """Restore an earlier version's content. It returns as a draft --
        reachable, but not silently re-activated (K2, K3)."""
        card = self._require(card_id)
        if card.status == "revoked":
            raise PermissionError(f"card {card_id} is revoked and stays disabled (K7)")
        earlier = [m for m in card.history if m["version"] == version]
        if not earlier:
            known = [m["version"] for m in card.history] or ["none"]
            raise ValueError(f"card {card_id} has no version {version} (have: {known})")
        card.history.append(copy.deepcopy(card.manifest))
        card.manifest = copy.deepcopy(earlier[-1])
        card.status = "draft"
        card.signed_by = None
        self._record(card, event="rolled_back", actor=actor,
                     detail=f"restored {version} as draft")
        return copy.deepcopy(card)

    # -- revocation and inventory (K7) --------------------------------------
    def revoke(self, card_id: str, *, actor: str, reason: str) -> Card:
        """Disable a card in full. There is no partial revocation and no
        way back through this gate; a replacement is a new card."""
        card = self._require(card_id)
        if not _non_empty(actor) or not _non_empty(reason):
            raise ValueError("revocation needs a named actor and a reason (K7)")
        if card.status == "revoked":
            raise ValueError(f"card {card_id} is already revoked")
        card.status = "revoked"
        self._record(card, event="revoked", actor=actor, detail=reason)
        return copy.deepcopy(card)

    def get(self, card_id: str) -> Card:
        return copy.deepcopy(self._require(card_id))

    def inventory(self) -> list[dict]:
        """Every card on record, readable back at any time (K7)."""
        return [{"card_id": c.card_id, "version": c.version,
                 "status": c.status, "signed_by": c.signed_by}
                for c in self._cards.values()]

    def active_cards(self) -> list[dict]:
        """The cards actually in use right now (K7)."""
        return [row for row in self.inventory() if row["status"] == "active"]

    # -- audit ----------------------------------------------------------------
    def _require(self, card_id: str) -> Card:
        try:
            return self._cards[card_id]
        except KeyError:
            raise KeyError(f"unknown card {card_id}") from None

    def _record(self, card: Card, *, event: str, actor: str, detail: str) -> None:
        entry = {
            "audit_id": uuid.uuid4().hex[:12],
            "ts": time.time(),
            "card_id": card.card_id,
            "version": card.version,
            "event": event,
            "actor": actor,
            "detail": detail,
            "status": card.status,
        }
        card.audit.append(entry)
        if self.audit_path:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def read_audit(self) -> list[dict]:
        if not self.audit_path or not self.audit_path.exists():
            return [entry for c in self._cards.values() for entry in c.audit]
        return [json.loads(line) for line in
                self.audit_path.read_text(encoding="utf-8").splitlines() if line]
