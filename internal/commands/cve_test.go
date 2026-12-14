package commands

import (
	"strings"
	"testing"

	"github.com/Uptimeify/cli/internal/client"
	"github.com/spf13/cobra"
)

func runCVE(t *testing.T, f *fake, args ...string) (string, error) {
	t.Helper()
	ops, err := Ops()
	if err != nil {
		t.Fatal(err)
	}
	root := &cobra.Command{Use: "uptimeify", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().Bool("json", false, "")
	var out strings.Builder
	Register(root, ops, Deps{
		NewClient:   func() (Doer, error) { return f, nil },
		Out:         &out,
		Err:         &out,
		In:          strings.NewReader(""),
		IsTTY:       func() bool { return false },
		StdoutIsTTY: func() bool { return false },
	})
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&out)
	err = root.Execute()
	return out.String(), err
}

func TestCVEMonitorCommands(t *testing.T) {
	cases := []struct {
		args         []string
		method, path string
		query        map[string]string
		body         string
	}{
		{[]string{"cve-monitors", "list", "--search", "php", "--statuses", "active"}, "GET", "/api/cve-monitors", map[string]string{"search": "php", "statuses": "active"}, ""},
		{[]string{"cve-monitors", "get", "5"}, "GET", "/api/cve-monitors/5", nil, ""},
		{[]string{"cve-monitors", "update", "5", "--field", "digestInterval=every_3_hours"}, "PATCH", "/api/cve-monitors/5", nil, `{"digestInterval":"every_3_hours"}`},
		{[]string{"cve-monitors", "update", "5", "--field", `products:=[{"productSlug":"php","versions":["8.3.1","8.4.3"]}]`}, "PATCH", "/api/cve-monitors/5", nil, `{"products":[{"productSlug":"php","versions":["8.3.1","8.4.3"]}]}`},
		{[]string{"cve-monitors", "findings", "export.pdf", "get", "5", "--states", "open"}, "GET", "/api/cve-monitors/5/findings/export.pdf", map[string]string{"states": "open"}, ""},
		{[]string{"cve-monitors", "delete", "5", "--yes"}, "DELETE", "/api/cve-monitors/5", nil, ""},
		{[]string{"cve-monitors", "findings", "list", "5", "--states", "open,patched", "--severities", "critical"}, "GET", "/api/cve-monitors/5/findings", map[string]string{"states": "open,patched", "severities": "critical"}, ""},
		{[]string{"cve-monitors", "findings", "update", "5", "9", "--field", "state=patched"}, "PATCH", "/api/cve-monitors/5/findings/9", nil, `{"state":"patched"}`},
		{[]string{"cve-monitors", "quota-preview", "get", "--product-count", "12", "--monitor-id", "5"}, "GET", "/api/cve-monitors/quota-preview", map[string]string{"productCount": "12", "monitorId": "5"}, ""},
		{[]string{"cve-suggestions", "list", "--customer-id", "3", "--per-page", "10"}, "GET", "/api/cve-suggestions", map[string]string{"customerId": "3", "perPage": "10"}, ""},
		{[]string{"cve-suggestions", "dismiss", "--field", "customerId:=3", "--field", "productSlug=php"}, "POST", "/api/cve-suggestions/dismiss", nil, `{"customerId":3,"productSlug":"php"}`},
		{[]string{"cve-products", "list", "--search", "nginx", "--category", "webserver"}, "GET", "/api/cve-products", map[string]string{"search": "nginx", "category": "webserver"}, ""},
	}
	for _, c := range cases {
		f := &fake{res: &client.Response{Status: 200, ContentType: "application/json", Body: []byte(`{"items":[]}`)}}
		out, err := runCVE(t, f, c.args...)
		if err != nil {
			t.Fatalf("%v: %v %s", c.args, err, out)
		}
		if len(f.calls) != 1 {
			t.Fatalf("%v: %d calls", c.args, len(f.calls))
		}
		got := f.calls[0]
		if got.method != c.method || got.path != c.path || got.body != c.body {
			t.Errorf("%v: got %s %s %q", c.args, got.method, got.path, got.body)
		}
		for k, v := range c.query {
			if got.query.Get(k) != v {
				t.Errorf("%v: query %s=%q want %q", c.args, k, got.query.Get(k), v)
			}
		}
	}
}

func TestCVEMonitorCreateReadsBodyFromStdin(t *testing.T) {
	in := `{"customerId":1,"name":"x","products":[{"productSlug":"php","versions":["8.3.1","8.4.3"]}]}`
	f := &fake{res: &client.Response{Status: 201, ContentType: "application/json", Body: []byte(`{"id":1}`)}}
	ops, _ := Ops()
	root := &cobra.Command{Use: "uptimeify", SilenceUsage: true, SilenceErrors: true}
	root.PersistentFlags().Bool("json", false, "")
	var out strings.Builder
	Register(root, ops, Deps{NewClient: func() (Doer, error) { return f, nil }, Out: &out, Err: &out,
		In:    strings.NewReader(in),
		IsTTY: func() bool { return false }, StdoutIsTTY: func() bool { return false }})
	root.SetArgs([]string{"cve-monitors", "create", "--body", "-"})
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || f.calls[0].method != "POST" || f.calls[0].body != in {
		t.Fatalf("%+v", f.calls)
	}
}

func TestCVEDeleteWithoutYesSendsNothing(t *testing.T) {
	f := &fake{}
	_, err := runCVE(t, f, "cve-monitors", "delete", "5")
	if err == nil || len(f.calls) != 0 {
		t.Fatalf("err=%v calls=%d", err, len(f.calls))
	}
}
