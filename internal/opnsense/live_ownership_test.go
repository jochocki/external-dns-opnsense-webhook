//go:build live

package opnsense

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/external-dns/endpoint"
)

// TestLiveOwnership runs external-dns's planner and TXT registry, with
// policy=sync, against a real dnsmasq backend. Everything it manages is inside
// LIVE_WRITE_DOMAIN. It goes through ApplyChanges, which reloads dnsmasq, so it
// also needs LIVE_RECONFIGURE.
//
//	LIVE_WRITE_DOMAIN=scratch.invalid LIVE_RECONFIGURE=1 \
//	  go test -tags=live ./internal/opnsense/ -run TestLiveOwnership -v
func TestLiveOwnership(t *testing.T) {
	domain := os.Getenv("LIVE_WRITE_DOMAIN")
	if domain == "" || os.Getenv("LIVE_RECONFIGURE") == "" {
		t.Skip("needs LIVE_WRITE_DOMAIN and LIVE_RECONFIGURE")
	}

	provider, err := NewOpnsenseProvider(endpoint.NewDomainFilter([]string{domain}), &Config{
		Host:          os.Getenv("OPNSENSE_HOST"),
		Key:           os.Getenv("OPNSENSE_API_KEY"),
		Secret:        os.Getenv("OPNSENSE_API_SECRET"),
		Plugin:        "dnsmasq",
		SkipTLSVerify: os.Getenv("OPNSENSE_SKIP_TLS_VERIFY") != "false",
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	p := provider.(*Provider)
	d := p.client.plugin.(*dnsmasqPlugin)

	rows := func() []dnsmasqSearchRow {
		t.Helper()
		r, err := d.fetchRows(p.client)
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		return r
	}
	// split separates the scratch entries from everything else.
	split := func() (scratch map[string]dnsmasqSearchRow, others map[string]dnsmasqSearchRow) {
		scratch, others = map[string]dnsmasqSearchRow{}, map[string]dnsmasqSearchRow{}
		for _, r := range rows() {
			if r.Domain == domain {
				scratch[r.Host+"/"+recordTypeFromIP(r.IP)] = r
			} else {
				others[r.UUID] = r
			}
		}
		return scratch, others
	}

	scratch, before := split()
	if len(scratch) != 0 {
		t.Fatalf("preflight: entries already exist in %s", domain)
	}
	for _, r := range before {
		if strings.Contains(r.Cnames+" "+r.Descr, domain) {
			t.Fatalf("preflight: an existing entry already mentions %s", domain)
		}
	}
	t.Logf("preflight: %d existing entries, none in %s", len(before), domain)

	t.Cleanup(func() {
		left, _ := split()
		for _, r := range left {
			if err := p.client.mutate(d.delPath(r.UUID), []byte(emptyJSONObject)); err != nil {
				t.Errorf("cleanup: %v", err)
			}
		}
		if err := p.client.reconfigure(); err != nil {
			t.Errorf("cleanup: reconfigure: %v", err)
		}
		left, after := split()
		if len(left) != 0 {
			t.Errorf("cleanup: %d scratch entries remain", len(left))
		}
		if !reflect.DeepEqual(before, after) {
			t.Errorf("entries outside %s differ from before the test (%d before, %d after)", domain, len(before), len(after))
		} else {
			t.Logf("cleanup: all %d existing entries unchanged", len(after))
		}
	})

	name := func(h string) string { return h + "." + domain }

	// A hand-made entry with an alias and awkward characters in its description.
	manual, err := json.Marshal(map[string]map[string]string{"host": {
		"host": "manual", "domain": domain, "ip": "192.0.2.9",
		"cnames": name("files"), "descr": `made by hand: "quotes" <angles> & ampersand`,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.client.mutate(d.addPath(), manual); err != nil {
		t.Fatalf("create manual entry: %v", err)
	}
	s, _ := split()
	manualRow := s["manual/A"]
	t.Logf("manual descr as read back: %q", manualRow.Descr)

	// A rejected write must surface as an error.
	bad := []byte(`{"host":{"host":"bad","domain":"` + domain + `","ip":"not-an-ip"}}`)
	if err := p.client.mutate(d.addPath(), bad); err == nil {
		t.Error("an invalid entry was not reported as an error")
	} else {
		t.Logf("ok: rejected write reported: %v", err)
	}

	// Enough aliases, with realistic resource labels, to go well past 255
	// characters of description on one entry.
	desired := func(ip, wwwTarget string) []*endpoint.Endpoint {
		eps := []*endpoint.Endpoint{
			a(name("app"), ip),
			endpoint.NewEndpoint(name("app"), "AAAA", "2001:db8::1"),
			a(name("other"), "192.0.2.11"),
			cname(name("www"), name(wwwTarget)),
			cname(name("alias-one"), name("app")),
			cname(name("alias-two"), name("app")),
			// Claims on hand-made names, which must be ignored.
			a(name("manual"), "192.0.2.99"),
			cname(name("files"), name("other")),
		}
		for _, ep := range eps {
			ep.Labels[endpoint.ResourceLabelKey] = "httproute/some-namespace/some-application-name"
		}
		return eps
	}
	settled := func(step string, want []*endpoint.Endpoint) {
		t.Helper()
		if c := syncOnce(t, p, "livetest", "", want...); c.HasChanges() {
			t.Errorf("%s: not settled: create=%v update=%v delete=%v", step, c.Create, c.UpdateNew, c.Delete)
		}
		s, _ := split()
		if !reflect.DeepEqual(s["manual/A"], manualRow) {
			t.Errorf("%s: manual entry changed: %+v", step, s["manual/A"])
		}
		t.Logf("checked: %s", step)
	}

	want := desired("192.0.2.10", "app")
	syncOnce(t, p, "livetest", "", want...)
	settled("create", want)
	s, _ = split()
	created := s["app/A"]
	if len(s) != 4 || created.UUID == "" {
		t.Fatalf("want manual, app A, app AAAA and other, got %+v", s)
	}
	t.Logf("app entry: cnames=%q", created.Cnames)
	t.Logf("app entry: descr is %d characters: %s", len(created.Descr), created.Descr)
	resolve(t, p.client, name("app"), name("www"))

	want = desired("192.0.2.20", "app")
	syncOnce(t, p, "livetest", "", want...)
	settled("update address", want)
	s, _ = split()
	if u := s["app/A"]; u.UUID != created.UUID || u.IP != "192.0.2.20" || u.Cnames != created.Cnames {
		t.Errorf("address update was not in place: %+v", u)
	}

	want = desired("192.0.2.20", "other")
	syncOnce(t, p, "livetest", "", want...)
	settled("move alias", want)
	s, _ = split()
	if s["other/A"].Cnames != name("www") || strings.Contains(s["app/A"].Descr, "cname-"+name("www")) {
		t.Errorf("alias did not move cleanly: app=%+v other=%+v", s["app/A"], s["other/A"])
	}

	syncOnce(t, p, "another-owner", "")
	s, _ = split()
	if len(s) != 4 {
		t.Errorf("another owner removed records: %+v", s)
	}
	t.Log("checked: another owner")

	syncOnce(t, p, "livetest", "")
	settled("remove everything", nil)
	s, _ = split()
	if len(s) != 1 {
		t.Errorf("want only the manual entry, got %+v", s)
	}

	records, err := p.Records(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("records left in %s: %v", domain, records)

	resp, err := p.client.doRequest(http.MethodGet, "service/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	status, _ := io.ReadAll(resp.Body)
	t.Logf("dnsmasq status: %s", status)
}

// resolve reports what dnsmasq itself answers. It only logs, as the port may
// not be reachable from here.
func resolve(t *testing.T, c *httpClient, names ...string) {
	t.Helper()
	resp, err := c.doRequest(http.MethodGet, "settings/get", nil)
	if err != nil {
		t.Logf("resolve: %v", err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	var settings struct {
		Dnsmasq struct {
			Port string `json:"port"`
		} `json:"dnsmasq"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&settings); err != nil {
		t.Logf("resolve: %v", err)
		return
	}
	port := settings.Dnsmasq.Port
	if port == "" {
		port = "53"
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(c.baseURL.Hostname(), port))
	}}
	time.Sleep(2 * time.Second)
	for _, n := range names {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		addrs, err := r.LookupHost(ctx, n+".")
		cancel()
		t.Logf("dnsmasq (port %s) resolves %s -> %v %v", port, n, addrs, err)
	}
}
