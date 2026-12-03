package corpusreaders

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

func init() { register(verificationFee()) }

// verificationFee judges corpora/vectors-verification-fee/: a facilitator's log
// of one merchant payment it gated with a paid verification. The fee settles only
// on a completed check (approved or rejected); the caller's fee requirement must
// match a quote the facilitator fetched during that verification (at or after its
// request, not after the next one's) by network,
// asset contract, payee and base-unit amount; the fee authorization pays that
// requirement, is signed by the merchant payer, is not the merchant
// authorization and pays for one verification;
// access is granted only on approval with the merchant payment and the fee
// settled. The rules and their order are those of
// packaging/agent_evidence_vectors/verificationfee.py.
func verificationFee() ruleCorpus {
	return ruleCorpus{
		suite:     "verification-fee/v1",
		accept:    "verification_fee_holds",
		malformed: "record_malformed",
		maxDepth:  vfMaxDepth,
		rules: []rlRule{
			{"record_malformed", vfMalformed},
			{"outcome_unknown", func(r any) bool {
				return vfAny(r, func(a map[string]any) bool { return !vfIn(a["outcome"], vfOutcomes) })
			}},
			{"amount_not_base_units", vfAmountNotBaseUnits},
			{"fee_without_quote", func(r any) bool {
				return vfAny(r, func(a map[string]any) bool {
					return vfFee(a) != nil && rlGet(a, "fee.quote") == nil && vfProceeded(a)
				})
			}},
			{"fee_quote_not_fresh", vfQuoteNotFresh},
			{"fee_network_not_quoted", vfQuoteDiffers("network", evmNetwork)},
			{"fee_asset_not_quoted", vfQuoteDiffers("asset", vfLower)},
			{"fee_payee_not_quoted", vfQuoteDiffers("payTo", vfLower)},
			{"fee_amount_not_quoted", vfQuoteDiffers("amount", vfUnits)},
			{"fee_authorization_not_requirement", vfAuthorizationNotRequirement},
			{"fee_payer_not_merchant_payer", vfPayerNotMerchant},
			{"fee_authorization_is_merchant_authorization", func(r any) bool {
				merchant := vfMerchantKey(r)
				return vfAny(r, func(a map[string]any) bool {
					fee := vfFee(a)
					return fee != nil && vfProceeded(a) && vfFeeKey(fee) == merchant
				})
			}},
			{"fee_authorization_reused", vfReused},
			{"fee_settled_without_terminal_outcome", func(r any) bool {
				return vfAny(r, func(a map[string]any) bool {
					return vfFee(a) != nil && vfFeeStatus(a) != "not_attempted" && !vfIn(a["outcome"], vfTerminal)
				})
			}},
			{"terminal_outcome_fee_not_attempted", func(r any) bool {
				return vfAny(r, func(a map[string]any) bool {
					return vfFee(a) != nil && vfFeeStatus(a) == "not_attempted" && vfIn(a["outcome"], vfTerminal)
				})
			}},
			{"merchant_settled_without_approval", func(r any) bool {
				return vfAny(r, func(a map[string]any) bool {
					return rlGet(a, "merchant_settlement.status") != any("not_attempted") && a["outcome"] != any("approved")
				})
			}},
			{"access_granted_without_approval", func(r any) bool {
				return vfAny(r, func(a map[string]any) bool {
					return a["access"] == any("granted") && a["outcome"] != any("approved")
				})
			}},
			{"access_granted_fee_unsettled", func(r any) bool {
				return vfAny(r, func(a map[string]any) bool {
					return a["access"] == any("granted") && vfFee(a) != nil && vfFeeStatus(a) != "settled"
				})
			}},
			{"access_granted_merchant_unsettled", func(r any) bool {
				return vfAny(r, func(a map[string]any) bool {
					return a["access"] == any("granted") && rlGet(a, "merchant_settlement.status") != any("settled")
				})
			}},
		},
	}
}

var (
	vfOutcomes = map[string]bool{
		"approved": true, "rejected": true, "pending": true, "timeout": true, "error": true, "not_run": true,
	}
	vfTerminal    = map[string]bool{"approved": true, "rejected": true}
	vfSettlements = map[string]bool{"settled": true, "failed": true, "not_attempted": true}
	vfAccess      = map[string]bool{"granted": true, "denied": true}

	vfAddress = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	vfHex32   = regexp.MustCompile(`^0x[0-9a-fA-F]{64}$`)
	// vfBaseUnits is an unsigned base-10 integer with no leading zero and at most
	// 78 digits (2^256-1 has 78), BASE_UNITS in verificationfee.py.
	vfBaseUnits = regexp.MustCompile(`^(0|[1-9][0-9]{0,77})$`)
	vfDigits    = regexp.MustCompile(`^[0-9]+$`)
	vfInstantRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	vfUint256   = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
)

// vfMaxDepth is MAX_DEPTH in verificationfee.py: a case file holding more arrays
// and objects open at once is malformed. encoding/json reads 10000 levels and
// CPython about 1000 on 3.11 and 10000 on 3.12 and 3.13, so without a bound of the
// reader's own a record nested 2000 deep reads one way here and another there.
const vfMaxDepth = 512

const vfSchema = "verification-fee-record/v1"

// vfIn is membership of a closed set of strings; any other type is not a member.
func vfIn(v any, set map[string]bool) bool {
	s, ok := v.(string)
	return ok && set[s]
}

func vfMatch(re *regexp.Regexp, v any) bool {
	s, ok := v.(string)
	return ok && re.MatchString(s)
}

// vfInstant is the instant an RFC 3339 UTC timestamp with a Z and whole seconds
// names; ok is false for any other value. The calendar is the proleptic
// Gregorian one from year 0001, as Python's datetime has it: time.Parse also
// reads year 0000, which the Python reader cannot represent.
func vfInstant(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok || !vfInstantRe.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	return t, err == nil && t.Year() >= 1
}

// vfLower is a comparison key: a string without regard to letter case, any other
// value by its type and value, so a string never equals a non-string.
func vfLower(v any) string {
	if s, ok := v.(string); ok {
		return "s:" + strings.ToLower(s)
	}
	return fmt.Sprintf("o:%T:%v", v, v)
}

// vfUnits is a comparison key: a string of ASCII digits by the integer it names,
// written without leading zeros (no conversion, so no length matters), any other
// value as vfLower keys it.
func vfUnits(v any) string {
	if s, ok := v.(string); ok && vfDigits.MatchString(s) {
		if trimmed := strings.TrimLeft(s, "0"); trimmed != "" {
			return "n:" + trimmed
		}
		return "n:0"
	}
	return vfLower(v)
}

func vfAttempts(r any) []map[string]any {
	var out []map[string]any
	for _, item := range rlList(rlGet(r, "attempts")) {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func vfAny(r any, test func(map[string]any) bool) bool {
	for _, a := range vfAttempts(r) {
		if test(a) {
			return true
		}
	}
	return false
}

func vfFee(a map[string]any) map[string]any { return rlMap(a["fee"]) }

func vfFeeStatus(a map[string]any) any { return rlGet(a, "fee.settlement.status") }

// vfProceeded is whether the facilitator went past its fee check: it asked for a
// verdict, attempted the fee settlement or granted access.
func vfProceeded(a map[string]any) bool {
	feeAttempted := vfFee(a) != nil && vfFeeStatus(a) != any("not_attempted")
	return a["outcome"] != any("not_run") || feeAttempted || a["access"] == any("granted")
}

// vfQuoted is the fee leg of an attempt that relied on it and has a quote, else nil.
func vfQuoted(a map[string]any) map[string]any {
	fee := vfFee(a)
	if fee == nil || !vfProceeded(a) || rlMap(fee["quote"]) == nil {
		return nil
	}
	return fee
}

// Shape.

func vfRequirementOK(v any) bool {
	node := rlMap(v)
	if node == nil {
		return false
	}
	_, amount := node["amount"]
	return evmNetwork(node["network"]) != "" && vfMatch(vfAddress, node["asset"]) &&
		vfMatch(vfAddress, node["payTo"]) && amount
}

func vfAuthorizationOK(v any) bool {
	node := rlMap(v)
	if node == nil {
		return false
	}
	_, value := node["value"]
	return vfMatch(vfAddress, node["from"]) && vfMatch(vfAddress, node["to"]) &&
		vfMatch(vfHex32, node["nonce"]) && value
}

func vfSettlementOK(v any) bool {
	node := rlMap(v)
	if node == nil || !vfIn(node["status"], vfSettlements) {
		return false
	}
	transaction, named := node["transaction"]
	if node["status"] == "settled" {
		return vfMatch(vfHex32, transaction)
	}
	return !named
}

func vfFeeOK(v any) bool {
	if v == nil {
		return true
	}
	fee := rlMap(v)
	if fee == nil {
		return false
	}
	quote, present := fee["quote"]
	if !present {
		return false
	}
	if quote != nil {
		q := rlMap(quote)
		if q == nil {
			return false
		}
		if _, ok := vfInstant(q["fetched_at"]); !ok || !vfRequirementOK(q["requirement"]) {
			return false
		}
	}
	return vfRequirementOK(fee["requirement"]) && vfAuthorizationOK(fee["authorization"]) &&
		vfSettlementOK(fee["settlement"])
}

func vfAttemptOK(v any) bool {
	a := rlMap(v)
	if a == nil {
		return false
	}
	_, timed := vfInstant(a["verify_requested_at"])
	fee, hasFee := a["fee"]
	return timed && vfIn(a["access"], vfAccess) && vfSettlementOK(a["merchant_settlement"]) &&
		hasFee && vfFeeOK(fee)
}

func vfMalformed(r any) bool {
	if rlMap(r) == nil || rlGet(r, "schema") != any(vfSchema) {
		return true
	}
	if !vfRequirementOK(rlGet(r, "merchant.requirement")) || !vfAuthorizationOK(rlGet(r, "merchant.authorization")) {
		return true
	}
	attempts := rlList(rlGet(r, "attempts"))
	if len(attempts) == 0 {
		return true
	}
	var previous time.Time
	for i, a := range attempts {
		if !vfAttemptOK(a) {
			return true
		}
		at, _ := vfInstant(rlGet(a, "verify_requested_at"))
		if i > 0 && !at.After(previous) {
			return true
		}
		previous = at
	}
	return false
}

func vfAmountNotBaseUnits(r any) bool {
	values := []any{rlGet(r, "merchant.requirement.amount"), rlGet(r, "merchant.authorization.value")}
	for _, a := range vfAttempts(r) {
		if vfFee(a) == nil {
			continue
		}
		values = append(values, rlGet(a, "fee.requirement.amount"), rlGet(a, "fee.authorization.value"))
		if rlMap(rlGet(a, "fee.quote")) != nil {
			values = append(values, rlGet(a, "fee.quote.requirement.amount"))
		}
	}
	for _, v := range values {
		s, ok := v.(string)
		if !ok || !vfBaseUnits.MatchString(s) {
			return true
		}
		n, _ := new(big.Int).SetString(s, 10)
		if n.Cmp(vfUint256) > 0 {
			return true
		}
	}
	return false
}

// vfQuoteNotFresh is whether a quote did not serve the verification it is
// recorded for: fetched before that request, or after the next verification's
// request, which it can no longer have served.
func vfQuoteNotFresh(r any) bool {
	attempts := vfAttempts(r)
	for i, a := range attempts {
		fee := vfQuoted(a)
		if fee == nil {
			continue
		}
		fetched, fok := vfInstant(rlGet(fee, "quote.fetched_at"))
		requested, rok := vfInstant(a["verify_requested_at"])
		if !fok || !rok {
			continue
		}
		if fetched.Before(requested) {
			return true
		}
		if i+1 < len(attempts) {
			if following, ok := vfInstant(attempts[i+1]["verify_requested_at"]); ok && fetched.After(following) {
				return true
			}
		}
	}
	return false
}

func vfQuoteDiffers(field string, key func(any) string) func(any) bool {
	return func(r any) bool {
		return vfAny(r, func(a map[string]any) bool {
			fee := vfQuoted(a)
			return fee != nil && key(rlGet(fee, "requirement."+field)) != key(rlGet(fee, "quote.requirement."+field))
		})
	}
}

func vfAuthorizationNotRequirement(r any) bool {
	return vfAny(r, func(a map[string]any) bool {
		fee := vfFee(a)
		if fee == nil || !vfProceeded(a) {
			return false
		}
		return vfLower(rlGet(fee, "authorization.to")) != vfLower(rlGet(fee, "requirement.payTo")) ||
			vfUnits(rlGet(fee, "authorization.value")) != vfUnits(rlGet(fee, "requirement.amount"))
	})
}

// vfPayerNotMerchant fires when a proceeded fee authorization is signed by
// someone other than the merchant payer (source line 3497: "The payer signs the
// merchant authorization and, when quoted, a separate verification-fee
// authorization"). Both from fields have passed the ASCII address shape before
// any rule runs, so letter case is the only spelling they can differ by. It is
// _payer_not_merchant in verificationfee.py.
func vfPayerNotMerchant(r any) bool {
	payer := vfLower(rlGet(r, "merchant.authorization.from"))
	return vfAny(r, func(a map[string]any) bool {
		fee := vfFee(a)
		return fee != nil && vfProceeded(a) && vfLower(rlGet(fee, "authorization.from")) != payer
	})
}

// vfKey is an EIP-3009 authorization's identity: network, asset contract, payer
// and nonce.
func vfKey(network, asset, payer, nonce any) string {
	return strings.Join([]string{evmNetwork(network), vfLower(asset), vfLower(payer), vfLower(nonce)}, "|")
}

func vfMerchantKey(r any) string {
	return vfKey(rlGet(r, "merchant.requirement.network"), rlGet(r, "merchant.requirement.asset"),
		rlGet(r, "merchant.authorization.from"), rlGet(r, "merchant.authorization.nonce"))
}

func vfFeeKey(fee map[string]any) string {
	return vfKey(rlGet(fee, "requirement.network"), rlGet(fee, "requirement.asset"),
		rlGet(fee, "authorization.from"), rlGet(fee, "authorization.nonce"))
}

func vfReused(r any) bool {
	keys := map[string]bool{}
	transactions := map[string]bool{}
	for _, a := range vfAttempts(r) {
		fee := vfFee(a)
		if fee == nil || vfFeeStatus(a) != any("settled") {
			continue
		}
		key, transaction := vfFeeKey(fee), vfLower(rlGet(fee, "settlement.transaction"))
		if keys[key] || transactions[transaction] {
			return true
		}
		keys[key], transactions[transaction] = true, true
	}
	return false
}
