"""End-to-end demo on the synthetic screening card (SPEC K8).

Draft card -> invocation refused before sign-off -> activation refused
before sign-off -> human sign-off -> active -> a heuristic rule alone
cannot trigger the outward send -> evidence-backed rules can, and the
send still leaves as pending behind its send gate -> inventory read
back -> revocation disables the card in full.

Synthetic data only: no real property, client, account or send.
Writes its own transcript to examples/demo-output.txt.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gate.distill_gate import DistillGate  # noqa: E402

LINES: list[str] = []


def say(line: str = "") -> None:
    LINES.append(line)
    print(line)


def refused(label: str, call) -> None:
    try:
        call()
    except (PermissionError, ValueError) as exc:
        say(f"{label}: {exc}")
        return
    raise SystemExit(f"demo failed: {label} was not refused")


def main() -> int:
    manifest = json.loads(
        (ROOT / "examples" / "dealdesk-screening" / "card.json")
        .read_text(encoding="utf-8"))
    audit_path = ROOT / "examples" / "demo-audit.jsonl"
    audit_path.unlink(missing_ok=True)
    gate = DistillGate(audit_path)

    say("== judgment-distill-gate demo (synthetic card) ==")
    card = gate.create_card(manifest, actor="distillation")
    say(f"created {card.card_id} v{card.version} status={card.status} "
        f"source={card.manifest['source']['record_id']}")

    refused("invoke before sign-off refused",
            lambda: gate.invoke(card.card_id, ["R2"]))
    refused("activate before sign-off refused",
            lambda: gate.activate(card.card_id, actor="distillation"))

    gate.sign_off(card.card_id, signer="Jiahui Miao")
    card = gate.activate(card.card_id, actor="Jiahui Miao")
    say(f"signed off by {card.signed_by}; status={card.status}")

    refused("heuristic alone refused",
            lambda: gate.invoke(card.card_id, ["R3"]))

    result = gate.invoke(card.card_id, ["R2", "R3"])
    say(f"invoked rules {', '.join(result['rules_applied'])} -> "
        + "; ".join(result["outcomes"].values()))
    for action in result["outward_actions"]:
        say(f"outward {action['id']}: {action['status']} "
            f"(gate={action['send_gate']}, executed={action['executed']}, "
            f"card holds sending rights={action['holds_sending_rights']})")

    say(f"cards in use: {gate.active_cards()}")

    gate.revoke(card.card_id, actor="Jiahui Miao",
                reason="demo ends; card withdrawn")
    refused("invoke after revocation refused",
            lambda: gate.invoke(card.card_id, ["R2"]))
    say(f"cards in use after revocation: {gate.active_cards()}")
    say(f"audit entries written: {len(gate.read_audit())}")

    (ROOT / "examples" / "demo-output.txt").write_text(
        "\n".join(LINES) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
