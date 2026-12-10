"""Key-path tests: K1 provenance, K3 sign-off, K4 sending rights,
K7 revocation -- plus the K2/K5/K6 rules they lean on."""

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gate.distill_gate import DistillGate  # noqa: E402

EXAMPLE = json.loads(
    (ROOT / "examples" / "dealdesk-screening" / "card.json")
    .read_text(encoding="utf-8"))


def manifest(**overrides):
    card = copy.deepcopy(EXAMPLE)
    card.update(overrides)
    return card


def active_gate(tmp_path=None):
    gate = DistillGate(tmp_path / "audit.jsonl" if tmp_path else None)
    card = gate.create_card(manifest(), actor="distillation")
    gate.sign_off(card.card_id, signer="Jiahui Miao")
    gate.activate(card.card_id, actor="Jiahui Miao")
    return gate, card.card_id


# -- K1: no demonstration pointer, no card --------------------------------

def test_k1_card_without_source_pointer_is_not_created():
    gate = DistillGate()
    with pytest.raises(ValueError, match="K1"):
        gate.create_card(manifest(source={}), actor="distillation")
    with pytest.raises(ValueError, match="K1"):
        gate.create_card(manifest(source={"demonstrator": "someone"}),
                         actor="distillation")
    assert gate.inventory() == []


def test_k1_malformed_text_hash_is_refused():
    gate = DistillGate()
    with pytest.raises(ValueError, match="SHA-256"):
        gate.create_card(manifest(source={"text_hash": "not-a-hash"}),
                         actor="distillation")


def test_k1_record_id_alone_is_a_valid_pointer():
    gate = DistillGate()
    card = gate.create_card(manifest(source={"record_id": "demo-1"}),
                            actor="distillation")
    assert card.status == "draft"


# -- K3: draft by default, sign-off before anything -------------------------

def test_k3_new_card_is_draft_whatever_the_manifest_claims():
    gate = DistillGate()
    card = gate.create_card(manifest(status="active"), actor="distillation")
    assert card.status == "draft"
    assert gate.active_cards() == []


def test_k3_unsigned_card_can_neither_activate_nor_be_invoked():
    gate = DistillGate()
    card = gate.create_card(manifest(), actor="distillation")
    with pytest.raises(PermissionError, match="K3"):
        gate.activate(card.card_id, actor="distillation")
    with pytest.raises(PermissionError, match="K3"):
        gate.invoke(card.card_id, ["R2"])


def test_k3_signed_but_not_active_still_cannot_be_invoked():
    gate = DistillGate()
    card = gate.create_card(manifest(), actor="distillation")
    gate.sign_off(card.card_id, signer="Jiahui Miao")
    with pytest.raises(PermissionError, match="K3"):
        gate.invoke(card.card_id, ["R2"])


def test_k3_sign_off_needs_a_named_human():
    gate = DistillGate()
    card = gate.create_card(manifest(), actor="distillation")
    with pytest.raises(ValueError, match="K3"):
        gate.sign_off(card.card_id, signer="  ")


def test_k3_status_cannot_be_edited_from_outside():
    gate = DistillGate()
    card = gate.create_card(manifest(), actor="distillation")
    card.status = "active"  # a copy; the registry never sees this
    assert gate.get(card.card_id).status == "draft"
    with pytest.raises(PermissionError):
        gate.invoke(card.card_id, ["R2"])


# -- K4: the card holds no sending rights -----------------------------------

def test_k4_outward_action_without_send_gate_is_refused():
    gate = DistillGate()
    bare = manifest()
    del bare["outward_actions"][0]["send_gate"]
    with pytest.raises(ValueError, match="K4"):
        gate.create_card(bare, actor="distillation")


def test_k4_card_claiming_sending_rights_is_refused():
    gate = DistillGate()
    greedy = manifest()
    greedy["outward_actions"][0]["send_gate"]["holds_sending_rights"] = True
    with pytest.raises(ValueError, match="no sending rights"):
        gate.create_card(greedy, actor="distillation")


def test_k4_rule_cannot_trigger_an_undeclared_outward_action():
    gate = DistillGate()
    sneaky = manifest()
    sneaky["rules"][0]["outward_action"] = "email-the-seller"
    with pytest.raises(ValueError, match="K4"):
        gate.create_card(sneaky, actor="distillation")


def test_k4_invocation_leaves_the_send_pending_never_executed():
    gate, card_id = active_gate()
    result = gate.invoke(card_id, ["R2"])
    (action,) = result["outward_actions"]
    assert action["status"] == "pending_send_gate"
    assert action["executed"] is False
    assert action["holds_sending_rights"] is False
    assert not hasattr(gate, "send") and not hasattr(gate, "execute")


# -- K7: revocation disables in full, inventory reads back -------------------

def test_k7_revoked_card_is_fully_disabled(tmp_path):
    gate, card_id = active_gate(tmp_path)
    assert [c["card_id"] for c in gate.active_cards()] == [card_id]
    gate.revoke(card_id, actor="Jiahui Miao", reason="criteria changed")
    assert gate.active_cards() == []
    with pytest.raises(PermissionError):
        gate.invoke(card_id, ["R2"])
    with pytest.raises(PermissionError, match="K3"):
        gate.activate(card_id, actor="Jiahui Miao")
    with pytest.raises(PermissionError, match="K7"):
        gate.revise(card_id, {"title": "back again"}, actor="distillation",
                    new_version="1.0.1", summary="try to revive")
    events = [row["event"] for row in gate.read_audit()]
    assert events == ["created", "signed", "activated", "revoked"]
    assert gate.read_audit()[-1]["detail"] == "criteria changed"


def test_k7_revocation_needs_actor_and_reason():
    gate, card_id = active_gate()
    with pytest.raises(ValueError, match="K7"):
        gate.revoke(card_id, actor="Jiahui Miao", reason="")


def test_k7_inventory_reads_back_every_status():
    gate, card_id = active_gate()
    gate.create_card(manifest(card_id="second-card"), actor="distillation")
    rows = {row["card_id"]: row["status"] for row in gate.inventory()}
    assert rows == {card_id: "active", "second-card": "draft"}


# -- K2 / K5 / K6: the rules underneath ---------------------------------------

def test_k2_revision_bumps_version_audits_and_drops_sign_off():
    gate, card_id = active_gate()
    with pytest.raises(ValueError, match="K2"):
        gate.revise(card_id, {"title": "same version"}, actor="editor",
                    new_version="1.0.0", summary="no bump")
    revised = gate.revise(card_id, {"title": "Screening, second pass"},
                          actor="editor", new_version="1.1.0",
                          summary="retitled after review")
    assert (revised.version, revised.status, revised.signed_by) == \
        ("1.1.0", "draft", None)
    last = revised.audit[-1]
    assert (last["event"], last["actor"], last["detail"]) == \
        ("revised", "editor", "retitled after review")
    with pytest.raises(PermissionError, match="K3"):
        gate.invoke(card_id, ["R2"])  # the old sign-off does not carry over


def test_k2_rollback_reaches_the_earlier_version_as_a_draft():
    gate, card_id = active_gate()
    gate.revise(card_id, {"title": "Screening, second pass"}, actor="editor",
                new_version="1.1.0", summary="retitled")
    restored = gate.rollback(card_id, "1.0.0", actor="editor")
    assert restored.version == "1.0.0"
    assert restored.manifest["title"] == EXAMPLE["title"]
    assert restored.status == "draft"


def test_k2_provenance_and_status_are_not_revisable():
    gate, card_id = active_gate()
    with pytest.raises(ValueError, match="not revisable"):
        gate.revise(card_id, {"source": {"record_id": "other"}},
                    actor="editor", new_version="2.0.0", summary="repoint")


def test_k5_both_sides_of_the_boundary_are_required():
    gate = DistillGate()
    for missing in ("applies_to", "does_not_apply_to"):
        card = manifest()
        card["applicability"][missing] = []
        with pytest.raises(ValueError, match="K5"):
            gate.create_card(card, actor="distillation")


def test_k6_rule_without_evidence_or_heuristic_marker_is_refused():
    gate = DistillGate()
    card = manifest()
    del card["rules"][0]["evidence_pointer"]
    with pytest.raises(ValueError, match="K6"):
        gate.create_card(card, actor="distillation")


def test_k6_heuristic_never_triggers_an_outward_action_alone():
    gate, card_id = active_gate()
    with pytest.raises(PermissionError, match="K6"):
        gate.invoke(card_id, ["R3"])
    # Alongside an evidence-backed rule it may ride along, named as such.
    result = gate.invoke(card_id, ["R2", "R3"])
    assert result["outward_actions"][0]["triggered_by"] == ["R2", "R3"]
    # A heuristic with no outward consequence in play stays usable:
    assert gate.invoke(card_id, ["R1"])["outward_actions"] == []
