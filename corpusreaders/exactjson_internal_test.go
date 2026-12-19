package corpusreaders

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type exactInner struct {
	Name string `json:"name"`
}

type exactEmbedded struct {
	Lent string `json:"lent"`
}

type exactProbe struct {
	exactEmbedded
	Plain   string
	Named   string                `json:"named,omitempty"`
	Skipped string                `json:"-"`
	hidden  string                // unexported: encoding/json never fills it
	Items   []exactInner          `json:"items"`
	Fixed   [1]exactInner         `json:"fixed"`
	ByKey   map[string]exactInner `json:"byKey"`
	Inner   *exactInner           `json:"inner"`
}

// exactUnmarshal reads a member only under the name its field reads; a case
// variant is not read, alone or beside the exact name, at any depth.
func TestExactUnmarshalReadsNamesExactly(t *testing.T) {
	var got exactProbe
	body := `{"lent":"a","LENT":"x","Plain":"b","plain":"x","named":"c","NAMED":"x","Skipped":"x","-":"x",` +
		`"hidden":"x","items":[{"name":"d","NAME":"x"}],"fixed":[{"Name":"x"}],` +
		`"byKey":{"k":{"name":"e","Name":"x"},"K":{"name":"f"}},"inner":{"NAME":"x"},"Items":[{"name":"x"}]}`
	if err := exactUnmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.Lent != "a" || got.Plain != "b" || got.Named != "c" || got.Skipped != "" || got.hidden != "" {
		t.Errorf("top-level members read by a name that is not exact: %+v", got)
	}
	if len(got.Items) != 1 || got.Items[0].Name != "d" || got.Fixed[0].Name != "" {
		t.Errorf("list members read by a name that is not exact: %+v %+v", got.Items, got.Fixed)
	}
	if got.ByKey["k"].Name != "e" || got.ByKey["K"].Name != "f" || got.Inner == nil || got.Inner.Name != "" {
		t.Errorf("map or pointer members read by a name that is not exact: %+v %+v", got.ByKey, got.Inner)
	}
}

// A value of another shape than its field is left for the decode, which refuses it;
// a repeated member and bytes that are not JSON are refused as strictUnmarshal refuses them.
func TestExactUnmarshalRefusesWhatStrictUnmarshalRefuses(t *testing.T) {
	for _, body := range []string{
		`{"items":{"name":"x"}}`, `{"byKey":[1]}`, `{"inner":"x"}`, `{"fixed":"x"}`, `[]`,
		`{"named":"a","named":"b"}`, `{"named":`, `{"named":"a"} {}`,
	} {
		var got exactProbe
		if err := exactUnmarshal([]byte(body), &got); err == nil {
			t.Errorf("exactUnmarshal(%s) read %+v; want an error", body, got)
		}
	}
}

// Each field of a timestamp is held to its range by the grammar, not by a parser:
// CPython 3.14 reads T24:00:00 as the next midnight.
func TestAuthorityInstantGrammarHoldsEachFieldToItsRange(t *testing.T) {
	for _, value := range []string{
		"2026-10-03T24:00:00Z", "2026-12-31T24:00:00Z", "2026-10-03T11:60:00Z", "2026-10-03T11:59:60Z",
		"2026-13-03T11:59:20Z", "2026-00-03T11:59:20Z", "2026-10-00T11:59:20Z", "2026-10-32T11:59:20Z",
		"2026-02-30T11:59:20Z", "0000-01-01T00:00:00Z",
	} {
		if _, ok := atdParse(value); ok {
			t.Errorf("atdParse(%q) read it", value)
		}
	}
	for _, value := range []string{"2026-10-03T23:59:59.999999Z", "2024-02-29T00:00:00+23:59", "0001-01-01T00:00:00Z"} {
		if _, ok := atdParse(value); !ok {
			t.Errorf("atdParse(%q) refused it", value)
		}
	}
}

func atdMember(t *testing.T, name string) ([]byte, []byte) {
	t.Helper()
	dir := filepath.Join("..", "corpora", "vectors-authority-at-dispatch", "cases", name)
	record, err := os.ReadFile(filepath.Join(dir, "record.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	dispatched, err := os.ReadFile(filepath.Join(dir, "dispatched.bin")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return record, dispatched
}

func atdAnswer(t *testing.T, body, dispatched []byte) string {
	t.Helper()
	record, err := atdRead(body)
	if err != nil {
		return "unreadable"
	}
	got, err := atdDecide(record, atdMatchesApproval(record, dispatched),
		atdRestoreNotRechecked(body, record.Evidence.ObservedAt))
	if err != nil {
		return "unreadable"
	}
	return got.Decision + " " + got.Reason
}

// The checks run in order and a check reads its timestamps only when it runs, so an
// earlier failing check decides a record whose later timestamp does not parse.
func TestAuthorityDispatchChecksInOrderBeforeAnUnreadableTimestamp(t *testing.T) {
	allow, allowBin := atdMember(t, "allow-restore-suspend-resume-rechecked")
	denied, deniedBin := atdMember(t, "restore-queued-retry-not-rechecked")
	cases := []struct {
		body       []byte
		dispatched []byte
		edits      [][2]string
		want       string
	}{
		{allow, allowBin, [][2]string{{`"contractId": `, `"contractIdX": `}, {`"observedAt": "2026-10-03T11:59:30Z"`, `"observedAt": "soon"`}}, "deny contract_id_missing"},
		{allow, allowBin, [][2]string{{`"contractId": `, `"contractIdX": `}, {`"decisionTime": "2026-10-03T12:00:00Z"`, `"decisionTime": "2026-10-03T24:00:00Z"`}}, "deny contract_id_missing"},
		{allow, allowBin, [][2]string{{`"observedAt": "2026-10-03T11:59:30Z"`, `"observedAt": "soon"`}}, "unreadable"},
		{allow, allowBin, [][2]string{{`"notBefore": "2026-10-03T11:50:00Z"`, `"notBefore": "soon"`}}, "unreadable"},
		{denied, deniedBin, [][2]string{{`"notBefore": `, `"notBefore": "soon", "x": `}}, "deny restore_authority_not_rechecked"},
		{denied, deniedBin, [][2]string{{`"expiresAt": `, `"expiresAt": "soon", "x": `}}, "deny restore_authority_not_rechecked"},
	}
	for _, c := range cases {
		body := string(c.body)
		for _, edit := range c.edits {
			if !strings.Contains(body, edit[0]) {
				t.Fatalf("no %s to edit", edit[0])
			}
			body = strings.Replace(body, edit[0], edit[1], 1)
		}
		if got := atdAnswer(t, []byte(body), c.dispatched); got != c.want {
			t.Errorf("edits %q: got %q, want %q", c.edits, got, c.want)
		}
	}
}

// observedAt, restoredAt, tool and target are read under their exact names, as the
// Python reader reads them.
func TestAuthorityDispatchReadsMemberNamesExactly(t *testing.T) {
	allow, allowBin := atdMember(t, "allow-restore-suspend-resume-rechecked")
	for _, c := range []struct {
		from, to, want string
	}{
		{`"observedAt": `, `"ObservedAt": `, "unreadable"},
		{`"observedAt": "2026-10-03T11:59:30Z"`, `"observedAt": "2026-10-03T11:59:30Z", "OBSERVEDAT": "2026-10-03T11:59:10Z"`, "allow authorized"},
		{`"restoredAt": `, `"RestoredAt": `, "deny restore_authority_not_rechecked"},
		{`"tool": "ticket.create"`, `"tool": "ticket.create", "TOOL": "other.tool"`, "allow authorized"},
		{`"target": `, `"TARGET": "queue/other", "target": `, "allow authorized"},
	} {
		body := strings.Replace(string(allow), c.from, c.to, 1)
		if got := atdAnswer(t, []byte(body), allowBin); got != c.want {
			t.Errorf("%s -> %s: got %q, want %q", c.from, c.to, got, c.want)
		}
	}
}
