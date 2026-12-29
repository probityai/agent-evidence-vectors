"""Read upstream AI Market invocation examples separately from x402 settlement."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from hypothesis import given
from hypothesis import strategies as st
from invocation import read_invocation

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "protocol"
KEY = Ed25519PublicKey.from_public_bytes(
    base64.b64decode("11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=")
)
V1 = (FIXTURES / "receipt-signed.json").read_bytes()
V2 = (FIXTURES / "receipt-v2-signed.json").read_bytes()


class TestReadInvocation:
    class TestPassingCases:
        @pytest.mark.parametrize(
            ("raw", "version", "success", "price"),
            [(V1, 1, True, "0.4"), (V2, 2, False, "0.0")],
        )
        def test_signed_outcomes(self, raw: bytes, version: int, success: bool, price: str) -> None:
            assert read_invocation(raw, KEY) == {
                "version": version,
                "success": success,
                "price_usd": price,
                "settlement": "not established",
            }

        @given(st.permutations(tuple(json.loads(V2))))
        def test_rejection_with_reordered_keys(self, order: list[str]) -> None:
            record = json.loads(V2)
            raw = json.dumps({name: record[name] for name in order}).encode()
            assert read_invocation(raw, KEY) == read_invocation(V2, KEY)

        def test_null_v1_extensions_are_absent(self) -> None:
            record = json.loads(V1)
            record.update(reason=None, refunded=None)
            assert read_invocation(json.dumps(record).encode(), KEY) == read_invocation(V1, KEY)

        def test_nulls_and_defaults(self) -> None:
            record = json.loads(V2)
            del record["success"], record["latency_ms"]
            record.update(plugin=None, category=None)
            assert read_invocation(json.dumps(record).encode(), KEY) == read_invocation(V2, KEY)

    class TestFailingCases:
        @pytest.mark.parametrize(
            ("raw", "before", "after"),
            [
                (V1, b"0.4", b"0.40"),
                (V2, b"0.0", b"0"),
                (V2, b'"latency_ms": 0', b'"latency_ms": 0.0'),
                (V1, b"true", b"false"),
                (V2, b"verification_below_threshold", b"other"),
            ],
        )
        def test_signed_content(self, raw: bytes, before: bytes, after: bytes) -> None:
            assert raw.count(before) == 1
            with pytest.raises(InvalidSignature, match="^$"):
                read_invocation(raw.replace(before, after), KEY)

        @pytest.mark.parametrize("version", [True, 2.0, "2", 3, None])
        def test_unsupported_version(self, version: object) -> None:
            record = json.loads(V2)
            record["signature"]["version"] = version
            with pytest.raises(ValueError, match="^unsupported signature version$"):
                read_invocation(json.dumps(record).encode(), KEY)

        def test_unsigned_fields_are_named(self) -> None:
            record = json.loads(V1)
            record.update(refunded=False, reason="other", category=None)
            with pytest.raises(ValueError, match="^unsigned fields: reason, refunded$"):
                read_invocation(json.dumps(record).encode(), KEY)

        @pytest.mark.parametrize(
            ("field", "value", "message"),
            [
                ("success", 1, "expected boolean success"),
                ("price_usd", "0.4", "expected numeric price_usd"),
                ("latency_ms", True, "expected numeric latency_ms"),
                ("transaction", "unsupported", "unexpected receipt fields"),
                ("signature", None, "expected signature object"),
                ("nonce", "", "expected nonempty nonce"),
            ],
        )
        def test_field_type(self, field: str, value: object, message: str) -> None:
            record = json.loads(V1)
            record[field] = value
            with pytest.raises(ValueError, match=f"^{message}$"):
                read_invocation(json.dumps(record).encode(), KEY)

        @pytest.mark.parametrize(
            ("raw", "message"),
            [
                (b"[]", "expected receipt object"),
                (b'{"success":true,"success":false}', "duplicate receipt member"),
                (V1.replace(b"0.4", b"NaN"), "expected finite JSON numbers"),
                (V1.replace(b"ed25519", b"unknown"), "unsupported signature format"),
                (V1.replace(b'"value": "', b'"value": "!!'), "invalid signature encoding"),
            ],
        )
        def test_shape(self, raw: bytes, message: str) -> None:
            with pytest.raises(ValueError, match=f"^{message}$"):
                read_invocation(raw, KEY)
