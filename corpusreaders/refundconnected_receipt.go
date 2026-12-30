package corpusreaders

// Items 2, 3 and 6 of "Receipt validity" in the corpus's INPUT-CONTRACT.md: the closed
// envelope of an APS receipt, its signature entries and what its stage allows. Each
// function is the one of the same purpose in refundconnected.py.

import "regexp"

const (
	apsIntent   = "aps:action-intent:v1"
	apsDecision = "aps:policy-decision:v1"
)

var (
	apsFields = []string{
		"profile", "receipt_id", "receipt_type", "issuer", "subject_agent", "action_ref",
		"delegation_ref", "issued_at", "evidence_refs", "result", "signatures",
	}
	apsChainFields  = []string{"decision_ref", "prev"}
	apsOutputFields = []string{"profile", "verdict", "effective_authority_ref", "constraints", "valid_until"}

	apsHex128Re = regexp.MustCompile(`^[0-9a-f]{128}$`)
	apsMillisRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)
)

func rcHas(o *rcObj, key string) bool {
	_, present := o.m[key]
	return present
}

func rcText(v any) bool {
	s, ok := v.(string)
	return ok && s != ""
}

// apsInstant is _instant: an exact UTC millisecond instant that exists.
func apsInstant(v any) bool {
	return rcMatch(apsMillisRe, v) && rcCatch(func() { rcTSms(v) }, "ValueError") == nil
}

// apsUnicodeOK is _unicode_ok: no lone surrogate and no Unicode noncharacter.
func apsUnicodeOK(s string) bool {
	if rcHasSurrogate(s) {
		return false
	}
	for _, r := range s {
		if (r >= 0xFDD0 && r <= 0xFDEF) || r&0xFFFE == 0xFFFE {
			return false
		}
	}
	return true
}

// apsStringsOK is _strings_ok.
func apsStringsOK(v any) bool {
	switch x := v.(type) {
	case string:
		return apsUnicodeOK(x)
	case []any:
		for _, item := range x {
			if !apsStringsOK(item) {
				return false
			}
		}
	case *rcObj:
		for _, key := range x.keys {
			if !apsUnicodeOK(key) || !apsStringsOK(x.m[key]) {
				return false
			}
		}
	}
	return true
}

// apsSorted reports whether the rows rise strictly by their named members, compared in
// order as UTF-8 bytes.
func apsSorted(rows []any, first, second string) bool {
	for i := 1; i < len(rows); i++ {
		a, b := rows[i-1].(*rcObj), rows[i].(*rcObj)
		x, y := rcStr(a.get(first)), rcStr(b.get(first))
		if x > y || (x == y && rcStr(a.get(second)) >= rcStr(b.get(second))) {
			return false
		}
	}
	return true
}

func apsEvidenceOK(v any) bool {
	refs, isList := rcList(v)
	if !isList {
		return false
	}
	for _, ref := range refs {
		entry, isObj := ref.(*rcObj)
		if !isObj || !rcKeysAre(entry, "artifact_type", "sha256") ||
			!rcText(entry.get("artifact_type")) || !rcMatch(rcHex64Re, entry.get("sha256")) {
			return false
		}
	}
	return apsSorted(refs, "artifact_type", "sha256")
}

// apsMembersOK reports a closed envelope: every required member, the two chain members
// at most, and nothing else.
func apsMembersOK(r *rcObj) bool {
	want := len(apsFields)
	for _, name := range apsFields {
		if !rcHas(r, name) {
			return false
		}
	}
	for _, name := range apsChainFields {
		if rcHas(r, name) {
			want++
		}
	}
	return len(r.keys) == want
}

// apsEnvelopeOK is _envelope_ok.
func apsEnvelopeOK(r *rcObj) bool {
	if !apsMembersOK(r) || !apsStringsOK(r) {
		return false
	}
	for _, name := range []string{"receipt_id", "action_ref", "decision_ref", "prev"} {
		if rcHas(r, name) && !rcMatch(rcHex64Re, r.get(name)) {
			return false
		}
	}
	return rcText(r.get("subject_agent")) && rcMatch(rcRefRe, r.get("delegation_ref")) &&
		apsInstant(r.get("issued_at")) && rcIsObj(r.get("result")) && apsEvidenceOK(r.get("evidence_refs"))
}

// apsEntriesOK is _signature_entries_ok.
func apsEntriesOK(v any, issuer string) bool {
	entries, isList := rcList(v)
	if !isList || len(entries) == 0 {
		return false
	}
	byIssuer := false
	for _, entry := range entries {
		sig, isObj := entry.(*rcObj)
		if !isObj || !rcKeysAre(sig, "signer", "key_id", "alg", "value") ||
			!rcText(sig.get("signer")) || !rcText(sig.get("key_id")) ||
			!rcEqStr(sig.get("alg"), "Ed25519") || !rcMatch(apsHex128Re, sig.get("value")) {
			return false
		}
		byIssuer = byIssuer || rcEqStr(sig.get("signer"), issuer)
	}
	return byIssuer && apsSorted(entries, "signer", "key_id")
}

func apsConstraintsOK(v any) bool {
	rows, isList := rcList(v)
	if !isList {
		return false
	}
	for i, row := range rows {
		if !rcIsStr(row) || (i > 0 && !rcLess(rows[i-1], row)) {
			return false
		}
	}
	return true
}

// apsOutputOK is _decision_output_ok. Whether each constraint is in NFC is not read here:
// the refund profile refuses every non-empty constraint list at DECISION_CONSTRAINTS.
func apsOutputOK(result *rcObj, issuedAt any) bool {
	if !rcKeysAre(result, apsOutputFields...) || !rcEqStr(result.get("profile"), "aps-core-decision-output-v1") ||
		!apsConstraintsOK(result.get("constraints")) {
		return false
	}
	authority, until, verdict := result.get("effective_authority_ref"), result.get("valid_until"), result.get("verdict")
	if rcEqStr(verdict, "deny") {
		return authority == nil && until == nil
	}
	return (rcEqStr(verdict, "permit") || rcEqStr(verdict, "narrow")) &&
		rcMatch(rcHex64Re, authority) && apsInstant(until) && rcLess(issuedAt, until)
}

// apsStageOK is _stage_ok: what the receipt's stage allows, read after its envelope.
func apsStageOK(r *rcObj) bool {
	result := r.get("result").(*rcObj)
	prev, ref := rcHas(r, "prev"), rcHas(r, "decision_ref")
	if rcEqStr(r.get("receipt_type"), apsIntent) {
		return rcEq(r.get("issuer"), r.get("subject_agent")) && !prev && !ref &&
			rcKeysAre(result, "profile", "status") &&
			rcEqStr(result.get("profile"), "aps-action-intent-result-v1") && rcEqStr(result.get("status"), "declared")
	}
	return prev && ref && apsOutputOK(result, r.get("issued_at"))
}
