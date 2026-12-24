package opnsense

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
	"sigs.k8s.io/external-dns/registry"
)

// These tests drive the provider through external-dns's own TXT registry and
// planner with policy=sync, so they exercise ownership as external-dns does.

// sync runs one external-dns reconciliation of the desired endpoints.
func syncOnce(t *testing.T, p *Provider, owner, prefix string, desired ...*endpoint.Endpoint) *plan.Changes {
	t.Helper()
	ctx := context.Background()
	managed := []string{"A", "AAAA", "CNAME"}

	reg, err := registry.NewTXTRegistry(p, prefix, "", owner, 0, "", managed, nil, false, nil)
	if err != nil {
		t.Fatalf("new registry: %v", err)
	}
	current, err := reg.Records(ctx)
	if err != nil {
		t.Fatalf("records: %v", err)
	}
	changes := (&plan.Plan{
		Policies:       []plan.Policy{&plan.SyncPolicy{}},
		Current:        current,
		Desired:        desired,
		ManagedRecords: managed,
		OwnerID:        owner,
	}).Calculate().Changes
	if changes.HasChanges() {
		if err := reg.ApplyChanges(ctx, changes); err != nil {
			t.Fatalf("apply: %v", err)
		}
	}
	return changes
}

func a(name, ip string) *endpoint.Endpoint {
	return endpoint.NewEndpoint(name, "A", ip)
}

func cname(name, target string) *endpoint.Endpoint {
	return endpoint.NewEndpoint(name, "CNAME", target)
}

// assertSettled checks that a second reconciliation finds nothing to do.
func assertSettled(t *testing.T, p *Provider, prefix string, desired ...*endpoint.Endpoint) {
	t.Helper()
	if c := syncOnce(t, p, "me", prefix, desired...); c.HasChanges() {
		t.Errorf("not settled: create=%v update=%v delete=%v", c.Create, c.UpdateNew, c.Delete)
	}
}

func TestSyncLifecycle(t *testing.T) {
	for _, prefix := range []string{"", "extdns-", "%{record_type}-own."} {
		t.Run("prefix="+prefix, func(t *testing.T) {
			stub := &dnsmasqStub{}
			p := stub.provider(t)
			desired := func(ip string) []*endpoint.Endpoint {
				return []*endpoint.Endpoint{
					a("app.example.com", ip),
					endpoint.NewEndpoint("app.example.com", "AAAA", "fd00::1"),
					cname("www.example.com", "app.example.com"),
				}
			}

			syncOnce(t, p, "me", prefix, desired("10.0.0.1")...)
			if len(stub.hosts) != 2 {
				t.Fatalf("want an A and an AAAA entry, got %+v", stub.hosts)
			}
			assertSettled(t, p, prefix, desired("10.0.0.1")...)

			syncOnce(t, p, "me", prefix, desired("10.0.0.2")...)
			if len(stub.deletedPaths) != 0 {
				t.Errorf("update must be in place, deleted %v", stub.deletedPaths)
			}
			i := slices.IndexFunc(stub.hosts, func(h dnsmasqSearchRow) bool { return recordTypeFromIP(h.IP) == "A" })
			if h := stub.hosts[i]; h.IP != "10.0.0.2" || h.Cnames != "www.example.com" {
				t.Errorf("unexpected entry after update: %+v", h)
			}
			assertSettled(t, p, prefix, desired("10.0.0.2")...)

			syncOnce(t, p, "me", prefix)
			if len(stub.hosts) != 0 {
				t.Errorf("sync should remove everything it created, left %+v", stub.hosts)
			}
		})
	}
}

func TestSyncMovesAliasWithItsOwnership(t *testing.T) {
	stub := &dnsmasqStub{}
	p := stub.provider(t)
	one, two := a("one.example.com", "10.0.0.1"), a("two.example.com", "10.0.0.2")

	syncOnce(t, p, "me", "", one, two, cname("www.example.com", "one.example.com"))
	syncOnce(t, p, "me", "", one, two, cname("www.example.com", "two.example.com"))

	for _, h := range stub.hosts {
		has := strings.Contains(h.Descr, "cname-www.example.com")
		if want := h.Host == "two"; has != want || (h.Cnames != "") != want {
			t.Errorf("entry %s: cnames=%q descr=%q", h.Host, h.Cnames, h.Descr)
		}
	}
	assertSettled(t, p, "", one, two, cname("www.example.com", "two.example.com"))
}

func TestSyncLeavesOtherEntriesAlone(t *testing.T) {
	manual := []dnsmasqSearchRow{
		{UUID: "m1", Host: "nas", Domain: "example.com", IP: "10.0.0.9", Descr: "the NAS", Cnames: "files.example.com"},
		{UUID: "m2", Host: "printer", Domain: "example.com", IP: "10.0.0.8"},
	}
	stub := &dnsmasqStub{hosts: append([]dnsmasqSearchRow(nil), manual...)}
	p := stub.provider(t)

	// Sources claim names that already exist by hand, then go away.
	syncOnce(t, p, "me", "", a("nas.example.com", "10.1.1.1"), cname("files.example.com", "printer.example.com"))
	syncOnce(t, p, "me", "")

	if !reflect.DeepEqual(stub.hosts, manual) || len(stub.setBodies) != 0 {
		t.Errorf("manual entries changed: %+v (writes %v)", stub.hosts, stub.setBodies)
	}
}

func TestSyncKeepsEntryCarryingAManualAlias(t *testing.T) {
	stub := &dnsmasqStub{}
	p := stub.provider(t)
	syncOnce(t, p, "me", "", a("app.example.com", "10.0.0.1"))

	stub.hosts[0].Cnames = "manual.example.com"
	stub.hosts[0].Descr = "noted by hand " + stub.hosts[0].Descr
	syncOnce(t, p, "me", "")

	if len(stub.hosts) != 1 || stub.hosts[0].Cnames != "manual.example.com" || stub.hosts[0].Descr != "noted by hand" {
		t.Errorf("want the entry kept and released, got %+v", stub.hosts)
	}
}

func TestSyncRespectsOwnerID(t *testing.T) {
	stub := &dnsmasqStub{}
	p := stub.provider(t)
	syncOnce(t, p, "cluster-a", "", a("app.example.com", "10.0.0.1"))
	syncOnce(t, p, "cluster-b", "")

	if len(stub.hosts) != 1 {
		t.Errorf("another owner's record was removed: %+v", stub.hosts)
	}
}

func TestParseDescrRoundTrip(t *testing.T) {
	const descr = "Office printer [external-dns a-p.example.com=heritage=external-dns,external-dns/owner=me]"
	text, owned := parseDescr(descr)
	if text != "Office printer" || owned["a-p.example.com"] != "heritage=external-dns,external-dns/owner=me" {
		t.Errorf("parsed %q %v", text, owned)
	}
	if got := formatDescr(text, owned); got != descr {
		t.Errorf("formatted %q", got)
	}
}

func TestFormatDescrGroupsIdenticalContent(t *testing.T) {
	owned := ownership{
		"www.example.com":       "owner=me,resource=one",
		"a-app.example.com":     "owner=me,resource=one",
		"cname-api.example.com": "owner=me,resource=two",
	}
	const want = "[external-dns a-app.example.com,www.example.com=owner=me,resource=one; " +
		"cname-api.example.com=owner=me,resource=two]"
	got := formatDescr("", owned)
	if got != want {
		t.Errorf("formatted %q", got)
	}
	if _, parsed := parseDescr(got); !reflect.DeepEqual(parsed, owned) {
		t.Errorf("parsed %v", parsed)
	}
}

func TestRejectedWriteIsAnError(t *testing.T) {
	err := decodeResult(strings.NewReader(`{"result":"failed","validations":{"host.descr":"nope"}}`), "settings/addHost", &apiResult{})
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("want the validation message, got %v", err)
	}
}
