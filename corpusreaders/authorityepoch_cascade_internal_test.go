package corpusreaders

// A kill (a revoke with an empty ref) revokes every grant of its subject, and a revocation
// reaches every grant below the revoked one, so the kill of any holder on a request's grant
// chain applies to the request. Each case below signs one authority log, its head and one
// request with test keys, writes them to a temporary directory and requires the answer the
// format states.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/probityai/agent-evidence-vectors/aee"
)

type aeTestEvent struct{ kind, subject, ref, parent, scope string }

func aeTestKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("authority-epoch-cascade-test/" + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func aeTestPublic(label string) []byte {
	return aeTestKey(label).Public().(ed25519.PublicKey)
}

func aeTestSign(t *testing.T, label, fragment string, claims map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := aee.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	msg := append([]byte(aeTypeURI+"#"+fragment+"\x00"), canonical...)
	return map[string]any{"claims": claims, "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(aeTestKey(label), msg))}
}

func aeTestWrite(t *testing.T, dir, name string, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return raw
}

// aeTestCase writes a genesis, the events, a head binding the last one and a request of
// subject for grant, all in epoch 0, and returns the case directory.
func aeTestCase(t *testing.T, events []aeTestEvent, subject, grant string) string {
	t.Helper()
	dir := t.TempDir()
	const logID, at = "authority-log-1", "1795000000000000000"
	logKid := aeKid(aeTestPublic("log"))
	all := append([]aeTestEvent{{kind: "genesis"}}, events...)
	names := []string{}
	previous := ""
	for i, e := range all {
		wire := aeTestSign(t, "log", "event", map[string]any{
			"v": 1, "log_id": logID, "seq": i, "epoch": 0, "kind": e.kind, "subject": e.subject,
			"ref": e.ref, "parent": e.parent, "cause": "", "scope": e.scope, "at_ns": at,
			"previous": previous, "kid": logKid,
		})
		name := fmt.Sprintf("event-%03d.json", i)
		previous = aeCanonicalDigest(aeTestWrite(t, dir, name, wire))
		names = append(names, name)
	}
	aeTestWrite(t, dir, "head.json", aeTestSign(t, "log", "head", map[string]any{
		"v": 1, "log_id": logID, "seq": len(all) - 1, "epoch": 0, "digest": previous, "at_ns": at,
		"kid": logKid,
	}))
	aeTestWrite(t, dir, "request.json", aeTestSign(t, "holder/"+subject, "request", map[string]any{
		"v": 1, "request_id": "request-1", "subject": subject, "grant_id": grant, "approval_id": "",
		"epoch": 0, "at_ns": at, "kid": aeKid(aeTestPublic("holder/" + subject)),
	}))
	holders := map[string]string{}
	for _, s := range []string{"agent-a", "agent-b", "agent-c"} {
		holders[s] = base64.StdEncoding.EncodeToString(aeTestPublic("holder/" + s))
	}
	aeTestWrite(t, dir, "case.json", map[string]any{
		"v": 1, "log_id": logID, "now_ns": at, "events": names, "head": "head.json",
		"request": "request.json",
		"keys":    map[string]any{"genesis": base64.StdEncoding.EncodeToString(aeTestPublic("log")), "holders": holders},
	})
	return dir
}

func TestAuthorityEpochKillReachesEveryGrantBelowTheKilledHolder(t *testing.T) {
	grant := func(ref, subject, parent string) aeTestEvent {
		return aeTestEvent{kind: "grant", ref: ref, subject: subject, parent: parent}
	}
	kill := func(subject, scope string) aeTestEvent {
		return aeTestEvent{kind: "revoke", subject: subject, scope: scope}
	}
	cases := []struct {
		name           string
		events         []aeTestEvent
		subject, grant string
		want           aeAnswer
	}{
		{"delegator killed after delegation",
			[]aeTestEvent{grant("g1", "agent-c", ""), grant("g2", "agent-a", "g1"), kill("agent-c", "all")},
			"agent-a", "g2", aeAnswer{"refuse", "revoked", "closed"}},
		{"delegator killed before delegation",
			[]aeTestEvent{grant("g1", "agent-c", ""), kill("agent-c", "all"), grant("g2", "agent-a", "g1")},
			"agent-a", "g2", aeAnswer{"refuse", "parent_revoked", "closed"}},
		{"grand-delegator killed for new admissions",
			[]aeTestEvent{grant("g1", "agent-c", ""), grant("g2", "agent-b", "g1"), grant("g3", "agent-a", "g2"), kill("agent-c", "new_admissions")},
			"agent-a", "g3", aeAnswer{"refuse", "revoked", "partial"}},
		{"kill of an unrelated subject",
			[]aeTestEvent{grant("g1", "agent-c", ""), grant("g2", "agent-a", "g1"), kill("agent-b", "all")},
			"agent-a", "g2", aeAnswer{"admit", "authority_valid", "live"}},
		{"kill of a subject off the chain",
			[]aeTestEvent{grant("g1", "agent-c", ""), grant("g2", "agent-a", ""), kill("agent-c", "all")},
			"agent-a", "g2", aeAnswer{"admit", "authority_valid", "live"}},
		{"killed requester presenting another grant",
			[]aeTestEvent{grant("g1", "agent-c", ""), kill("agent-a", "all")},
			"agent-a", "g1", aeAnswer{"refuse", "no_grant", "closed"}},
		{"kill of the requester stays revoked",
			[]aeTestEvent{grant("g1", "agent-c", ""), kill("agent-a", "all"), grant("g2", "agent-a", "g1")},
			"agent-a", "g2", aeAnswer{"refuse", "revoked", "closed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := aeDecide(aeTestCase(t, tc.events, tc.subject, tc.grant)); got != tc.want {
				t.Fatalf("want %v, got %v", tc.want, got)
			}
		})
	}
}
