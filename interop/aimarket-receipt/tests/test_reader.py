"""Controls for the offer-and-receipt reader: one mapped case and one refusal per rule."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
import reader
import run_aimarket
import world
from world import build, codes, read, sign, with_chain

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT.parents[1] / "corpora" / "vectors-agent-audit-record"
CS43 = CORPUS / "statements" / "v1f427d459a92a6db.json"


def digest_of(network: str, address: str) -> str:
    return hashlib.sha256(f"{network}:{address}".encode()).hexdigest()


def test_clean_call_maps_to_the_consumption_terms() -> None:
    answer = read(build())
    assert answer["verdict"] == "mapped", answer["refusals"]
    assert answer["consumption"] == {
        "requested": 2000,
        "asset": {"id": f"{world.NETWORK}/erc20:{world.TOKEN}", "decimals": 6},
        "payee": digest_of(world.NETWORK, world.PAYEE),
        "settled": {
            "amount": 2000,
            "asset": {"id": f"{world.NETWORK}/erc20:{world.TOKEN}", "decimals": 6},
            "payee": digest_of(world.NETWORK, world.PAYEE),
            "source": "chain",
            "transaction": world.TX,
        },
    }
    assert answer["evidence"]["payer"] == {
        "account": f"{world.NETWORK}:{world.PAYER}",
        "source": "signed-receipt",
        "member": None,
    }
    assert "payer" not in answer["consumption"]
    assert answer["axes"]["nonce"] == "not_evaluated"


def test_the_member_shapes_are_the_ones_the_record_reader_accepts() -> None:
    """Graft the mapped terms onto the corpus's CS43 consumption member and run the packaged
    reader's own checks over it (CS43 accepts; the same checks refuse CS44 to CS46 and CS51)."""
    from agent_evidence_vectors import auditrecord

    statement = json.loads(base64.b64decode(json.loads(CS43.read_text())["payload"]))
    entries = statement["predicate"]["evaluation"]["inputs"]
    member = next(e for e in entries if e["input"] == "consumption-state")["consumption"]
    mapped = read(build())["consumption"]
    member.update(mapped)
    auditrecord._consumption_shape(member)
    auditrecord._settled_against_approved(member)
    assert set(member["settled"]) == {"amount", "asset", "payee", "source", "transaction"}

    def refused(edit) -> str:
        changed = copy.deepcopy(member)
        edit(changed)
        with pytest.raises(auditrecord.Malformed) as caught:
            auditrecord._consumption_shape(changed)
            auditrecord._settled_against_approved(changed)
        return str(caught.value)

    assert (
        refused(lambda m: m["settled"].update(amount=m["requested"] + 1))
        == "consumption-settled-exceeds"
    )
    assert refused(lambda m: m["settled"].update(payee="0" * 64)) == "consumption-settled-differs"
    assert refused(
        lambda m: m["settled"]["asset"].update(id="eip155:8453/erc20:0x" + "9" * 40)
    ) == ("consumption-settled-differs")
    assert refused(lambda m: m["settled"].update(transaction="")) == "consumption-value-invalid"


def test_a_settlement_below_the_authorized_maximum_maps() -> None:
    answer = read(build(paid=1))
    assert answer["verdict"] == "mapped"
    assert answer["consumption"]["settled"]["amount"] == 1
    assert answer["consumption"]["requested"] == 2000


def test_the_amount_over_requested_is_refused_and_not_mapped() -> None:
    answer = read(build(paid=2001))
    assert answer["verdict"] == "refused" and "consumption" not in answer
    assert codes(answer) == ["amount_exceeds"]


def test_another_payee_or_asset_is_refused() -> None:
    assert codes(read(build(to=world.OTHER_PAYEE))) == ["payee_differs"]
    assert codes(read(build(contract=world.OTHER_TOKEN))) == ["asset_differs"]
    assert codes(read(build(to=world.OTHER_PAYEE, contract=world.OTHER_TOKEN, paid=3000))) == [
        "asset_differs",
        "payee_differs",
        "amount_exceeds",
    ]


def test_a_payment_from_someone_other_than_the_receipts_payer_is_refused() -> None:
    assert codes(read(build(sender=world.OTHER_PAYER))) == ["payer_differs"]


def test_no_transaction_on_a_nonzero_amount_is_refused() -> None:
    world_ = build(settlement={"transaction": ""})
    assert codes(read(world_)) == ["transaction_absent"]
    missing = build()
    del missing["settlement"]["transaction"]
    assert codes(read(missing)) == ["transaction_absent"]
    assert codes(
        reader.read(
            missing["offer_jws"],
            missing["receipt_jws"],
            None,
            missing["chain"],
            missing["selection"],
        )
    ) == ["transaction_absent"]


def test_a_zero_settlement_has_no_transaction_and_only_for_upto_or_a_zero_price() -> None:
    upto = build(offer={"scheme": "upto"}, settlement={"transaction": "", "amount": "0"})
    answer = read(upto)
    assert answer["verdict"] == "mapped", answer["refusals"]
    assert answer["consumption"]["settled"]["amount"] == 0
    assert answer["consumption"]["settled"]["transaction"] == ""
    exact = build(settlement={"transaction": "", "amount": "0"})
    assert codes(read(exact)) == ["transaction_absent"]
    free = build(offer={"amount": "0"}, settlement={"transaction": ""})
    assert read(free)["consumption"]["settled"] == {
        "amount": 0,
        "asset": {"id": f"{world.NETWORK}/erc20:{world.TOKEN}", "decimals": 6},
        "payee": digest_of(world.NETWORK, world.PAYEE),
        "source": "chain",
        "transaction": "",
    }


def test_the_signed_and_the_unsigned_hash_must_agree_and_a_signed_one_alone_suffices() -> None:
    assert codes(read(build(receipt={"transaction": world.OTHER_TX}))) == ["transaction_differs"]
    signed_only = build(receipt={"transaction": world.TX}, settlement={"transaction": ""})
    answer = read(signed_only)
    assert answer["verdict"] == "mapped"
    assert answer["evidence"]["transaction_binding"] == "signed-receipt"
    assert codes(read(build(settlement={"transaction": "0x12"}))) == ["transaction_malformed"]
    assert codes(read(build(settlement={"success": False}))) == ["settlement_unsuccessful"]
    assert codes(read(build(settlement={"payer": world.OTHER_PAYER}))) == ["payer_differs"]


@pytest.mark.parametrize(
    ("edit", "code"),
    [
        (lambda c: c["eth_getTransactionReceipt"].update(status="0x0"), "chain_status_failed"),
        (lambda c: c["eth_getTransactionByHash"].update(chainId="0x1"), "chain_network_differs"),
        (lambda c: c["eth_getTransactionByHash"].update(hash=world.OTHER_TX), "chain_hash_differs"),
        (
            lambda c: c["eth_getTransactionReceipt"].update(transactionHash=world.OTHER_TX),
            "chain_hash_differs",
        ),
        (lambda c: c["eth_getBlockByNumber"].update(hash="0x" + "cc" * 32), "chain_block_differs"),
        (
            lambda c: c["eth_getTransactionReceipt"]["logs"][1].update(removed=True),
            "chain_log_malformed",
        ),
        (
            lambda c: c["eth_getTransactionReceipt"]["logs"][1].update(
                transactionHash=world.OTHER_TX
            ),
            "chain_log_malformed",
        ),
        (
            lambda c: c["eth_getTransactionReceipt"]["logs"][1]["topics"].__setitem__(
                1, "0x" + "ff" * 32
            ),
            "chain_log_malformed",
        ),
        (lambda c: c["eth_getTransactionReceipt"].update(logs=[]), "transfer_none"),
        (lambda c: c.pop("eth_getBlockByNumber"), "chain_observation_invalid"),
    ],
)
def test_a_chain_observation_that_does_not_hold_is_refused(edit, code) -> None:
    answer = read(with_chain(build(), edit))
    assert answer["verdict"] == "refused" and "consumption" not in answer
    assert codes(answer) == [code]


def test_two_transfers_from_the_payer_are_ambiguous() -> None:
    extra = [world.transfer_log(world.TOKEN, world.PAYER, world.OTHER_PAYEE, 5, index=2)]
    assert codes(read(build(extra_logs=extra))) == ["transfer_ambiguous"]


def test_a_transfer_event_that_is_not_erc20_shaped_is_ignored_not_trusted() -> None:
    nft = world.transfer_log(world.TOKEN, world.PAYER, world.OTHER_PAYEE, 5, index=2)
    nft["topics"].append(world.word(world.PAYER))
    assert read(build(extra_logs=[nft]))["verdict"] == "mapped"


def test_decimals_are_read_from_the_chain_and_refused_when_unread() -> None:
    def drop(chain) -> None:
        chain["decimals"].clear()

    assert codes(read(with_chain(build(), drop))) == ["decimals_unread"]


def test_timing_a_receipt_follows_its_payment_and_an_offer_is_paid_before_it_expires() -> None:
    assert codes(read(build(receipt={"issuedAt": world.BLOCK_TIME - 1}))) == ["paid_after_receipt"]
    assert codes(read(build(offer={"validUntil": world.BLOCK_TIME - 1}))) == [
        "paid_after_offer_expiry"
    ]
    assert read(build(offer={"validUntil": 0}))["verdict"] == "mapped"
    no_expiry = build()
    payload = dict(no_expiry["offer_payload"])
    del payload["validUntil"]
    no_expiry["offer_jws"] = sign(payload)
    assert read(no_expiry)["verdict"] == "mapped"


def test_the_nonce_of_the_402_separates_two_payments_of_one_payer_payee_and_asset() -> None:
    """The control a stock payment cannot be told apart by without it: the same payer, payee and
    asset, a smaller amount, a time before the receipt. Every signed-record check passes."""
    other_call = build(paid=1000)
    other_call["chain"]["eth_getTransactionReceipt"]["logs"][0]["topics"][2] = "0x" + "88" * 32
    assert read(other_call)["verdict"] == "mapped"
    assert read(other_call)["axes"]["nonce"] == "not_evaluated"
    assert codes(read(other_call, challenge_nonce=world.NONCE)) == ["nonce_unmatched"]
    assert read(build(), challenge_nonce=world.NONCE)["axes"]["nonce"] == "pass"
    assert codes(read(build(), challenge_nonce="0x12")) == ["nonce_invalid"]


@pytest.mark.parametrize(
    ("offer", "code"),
    [
        ({"scheme": "streaming"}, "scheme_unsupported"),
        ({"network": "solana:mainnet"}, "network_unsupported"),
        ({"asset": "native"}, "asset_native_unsupported"),
        ({"asset": "0x12"}, "asset_invalid"),
        ({"payTo": "0x1218ff36C5d2e3B6A565CdB1A8B1ACCFc606Ad0a"}, "address_checksum_invalid"),
        ({"amount": "02000"}, "amount_invalid"),
        ({"amount": "2e3"}, "amount_invalid"),
        ({"amount": "-1"}, "amount_invalid"),
        ({"amount": str(2**53)}, "amount_unrepresentable"),
    ],
)
def test_offer_terms_outside_the_accepted_set_are_refused(offer, code) -> None:
    answer = read(build(offer=offer))
    assert answer["verdict"] == "refused"
    assert code in codes(answer)


def test_a_lowercase_address_names_the_same_payee_as_its_checksum_spelling() -> None:
    lower = read(build(offer={"payTo": world.PAYEE.lower()}))
    assert lower["verdict"] == "mapped"
    assert lower["consumption"] == read(build())["consumption"]


def test_the_signed_payloads_carry_exactly_their_members() -> None:
    assert "offer_fields" in codes(read(build(offer={"extra": "x"})))
    assert "receipt_fields" in codes(read(build(receipt={"extra": "x"})))
    assert "offer_fields" in codes(read(build(offer={"version": 2})))
    assert "offer_fields" in codes(read(build(offer={"validUntil": True})))
    assert "receipt_fields" in codes(read(build(receipt={"issuedAt": "1"})))


def test_offer_and_receipt_must_name_one_resource_network_and_selected_signer() -> None:
    assert "link_resource_differs" in codes(
        read(build(receipt={"resourceUrl": world.ORIGIN + "/other"}))
    )
    assert "link_origin_differs" in codes(
        read(build(receipt={"resourceUrl": "https://elsewhere.example/invoke"}))
    )
    assert "link_network_differs" in codes(read(build(receipt={"network": "eip155:1"})))
    unselected = build()
    unselected["selection"] = world.selection(world.OTHER_KEY)
    assert "offer_signer_unselected" in codes(read(unselected))
    nowhere = build()
    nowhere["selection"] = {"origins": {}}
    assert "offer_origin_unselected" in codes(read(nowhere))
    plain = build(
        offer={"resourceUrl": "http://pay.example/invoke"},
        receipt={"resourceUrl": "http://pay.example/invoke"},
    )
    assert "resource_invalid" in codes(read(plain))


def test_signed_by_another_key_or_with_a_forged_header_is_refused() -> None:
    forged = build()
    forged["offer_jws"] = sign(forged["offer_payload"], key=world.OTHER_KEY)
    assert "offer_signer_unselected" in codes(read(forged))
    resigned = build()
    head = {"alg": "EdDSA", "kid": world.kid_of(world.KEY)}
    bad = {
        "alg_none": {"alg": "none", "kid": head["kid"]},
        "alg_hs256": {"alg": "HS256", "kid": head["kid"]},
        "extra_jku": {**head, "jku": "https://evil.example/k"},
        "no_kid": {"alg": "EdDSA"},
        "kid_fragment": {"alg": "EdDSA", "kid": head["kid"].split("#")[0] + "#z6Mk"},
        "kid_not_didkey": {"alg": "EdDSA", "kid": "did:web:pay.example#key"},
    }
    for name, header in bad.items():
        resigned["offer_jws"] = sign(resigned["offer_payload"], header=header)
        answer = read(resigned)
        assert answer["verdict"] == "refused", name
        assert codes(answer)[0] in {"offer_header", "kid_invalid"}, (name, codes(answer))


def test_a_valid_signature_over_noncanonical_or_duplicate_payload_bytes_is_refused() -> None:
    world_ = build()
    payload = world_["offer_payload"]
    reordered = json.dumps(dict(reversed(list(payload.items()))), separators=(",", ":")).encode()
    world_["offer_jws"] = sign(payload, payload_bytes=reordered)
    assert codes(read(world_)) == ["offer_payload_noncanonical"]
    spaced = json.dumps(payload, sort_keys=True).encode()
    world_["offer_jws"] = sign(payload, payload_bytes=spaced)
    assert codes(read(world_)) == ["offer_payload_noncanonical"]
    duplicate = b'{"amount":"1","amount":"2000"}'
    world_["offer_jws"] = sign(payload, payload_bytes=duplicate)
    assert codes(read(world_)) == ["json_duplicate_member"]
    floated = b'{"amount":"2000","validUntil":1.5}'
    world_["offer_jws"] = sign(payload, payload_bytes=floated)
    assert codes(read(world_)) == ["json_float"]


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "...", "e30.e30.e30", None, 7])
def test_a_token_that_is_not_a_compact_jws_is_refused(token) -> None:
    broken = build()
    broken["receipt_jws"] = token
    assert "receipt_not_jws" in codes(read(broken)) or "receipt_header" in codes(read(broken))


def test_no_single_character_change_of_either_token_still_maps() -> None:
    """Fix the class: every one-character substitution of the offer and of the receipt, at every
    position, is refused (a flipped signature, header, payload or a noncanonical encoding)."""
    base = build()
    alphabet = "AB_-"
    for field in ("offer_jws", "receipt_jws"):
        token = base[field]
        for position, original in enumerate(token):
            if original == ".":
                continue
            for replacement in alphabet:
                if replacement == original:
                    continue
                changed = dict(base)
                changed[field] = token[:position] + replacement + token[position + 1 :]
                assert read(changed)["verdict"] == "refused", (field, position, replacement)


def test_the_recorded_real_cases_are_reproduced_and_say_what_they_are() -> None:
    report = run_aimarket.report()
    assert json.dumps(report, indent=2, sort_keys=True) + "\n" == run_aimarket.RECORDED.read_text(
        encoding="utf-8"
    )
    first, second = (case["answer"] for case in report["cases"])
    assert first["verdict"] == "mapped"
    assert first["consumption"]["settled"]["amount"] == 2000
    assert first["consumption"]["requested"] == 2000
    assert first["consumption"]["settled"]["payee"] == digest_of(
        "eip155:8453", "0x1218ff36C5d2e3B6A565CdB1A8B1AcCFc606Ad0a"
    )
    assert (
        first["evidence"]["payer"]["account"]
        == "eip155:8453:0x6E94c380d908531f9822035d6cc4c8D2B0186C9c"
    )
    assert first["evidence"]["transaction_binding"] == "unsigned"
    assert first["evidence"]["offer_signer"] == first["evidence"]["receipt_signer"] == "hub"
    assert second["verdict"] == "refused" and codes(second) == ["paid_after_receipt"]
    assert second["axes"]["nonce"] == "not_evaluated"


def test_both_recorded_routes_sign_offers_with_a_selected_key_to_one_payee() -> None:
    offers = run_aimarket.report()["offers"]
    assert [o["signer"] for o in offers] == ["hub", "gateway"]
    assert [o["requested"] for o in offers] == [2000, 1000]
    assert (
        offers[0]["payee"]
        == offers[1]["payee"]
        == digest_of("eip155:8453", "0x1218ff36C5d2e3B6A565CdB1A8B1AcCFc606Ad0a")
    )


def test_the_selected_keys_are_the_ones_the_service_publishes() -> None:
    """The claim that the kid is the key of signer_public_key, checked on the capture."""
    selection = json.loads((ROOT / "selection.json").read_text(encoding="utf-8"))
    hub = selection["origins"]["https://modelmarket.dev"]["keys"][0]
    receipt = reader.receipt_of(
        json.loads((ROOT / "fixtures/real/settlement-reconstructed-7818f7ba.json").read_text())
    )
    assert receipt is not None
    header = json.loads(reader.b64url_decode(receipt.split(".")[0], "x"))
    assert reader.key_of_kid(header["kid"]) == base64.b64decode(hub["public_key_b64"])
