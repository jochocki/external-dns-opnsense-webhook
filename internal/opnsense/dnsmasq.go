package opnsense

import (
	"encoding/json"
	"io"
	"strings"

	"sigs.k8s.io/external-dns/endpoint"
)

// dnsmasqPlugin implements pluginBackend for OPNsense dnsmasq.
type dnsmasqPlugin struct{}

// Dnsmasq represents CNAMEs as a list on the target host entry, and ownership
// in its description.
var (
	_ cnameLister     = (*dnsmasqPlugin)(nil)
	_ changeApplier   = (*dnsmasqPlugin)(nil)
	_ ownershipLister = (*dnsmasqPlugin)(nil)
)

// setHostPath is the endpoint for updating an existing host entry. Only the
// fields present in the request body are changed, so it can be used to rewrite
// the cnames list without resending the rest of the entry.
const dnsmasqSetHostPath = "settings/setHost/"

// Wire types — only used for JSON marshaling/unmarshaling within this file.

type dnsmasqSearchRow struct {
	UUID   string `json:"uuid"`
	Host   string `json:"host"`
	Domain string `json:"domain"`
	IP     string `json:"ip"`

	// Cnames is a comma-separated list of FQDNs that alias this entry.
	// Added in OPNsense 25.7; empty on earlier releases.
	Cnames string `json:"cnames"`

	Descr    string `json:"descr"`
	HWAddr   string `json:"hwaddr"`
	ClientID string `json:"client_id"`
}

type dnsmasqSearchResponse struct {
	Rows []dnsmasqSearchRow `json:"rows"`
}

type dnsmasqAddBody struct {
	Host struct {
		Host   string `json:"host"`
		Domain string `json:"domain"`
		IP     string `json:"ip"`
		Descr  string `json:"descr,omitempty"`
	} `json:"host"`
}

func (d *dnsmasqPlugin) basePath() string      { return "api/dnsmasq/" }
func (d *dnsmasqPlugin) searchMethod() string  { return "POST" }
func (d *dnsmasqPlugin) searchPath() string    { return "settings/searchHost" }
func (d *dnsmasqPlugin) searchBodyStr() string { return "{}" }
func (d *dnsmasqPlugin) addPath() string       { return "settings/addHost" }
func (d *dnsmasqPlugin) delPath(uuid string) string {
	return "settings/delHost/" + uuid
}

func (d *dnsmasqPlugin) supportsType(recordType string) bool {
	switch recordType {
	case "A", "AAAA", "CNAME":
		return true
	}
	return false
}

func (d *dnsmasqPlugin) decodeRecords(body io.Reader) ([]record, error) {
	var resp dnsmasqSearchResponse
	if err := json.NewDecoder(body).Decode(&resp); err != nil {
		return nil, err
	}

	records := make([]record, 0, len(resp.Rows))
	for _, row := range resp.Rows {
		records = append(records, record{
			uuid:       row.UUID,
			hostname:   row.Host,
			domain:     row.Domain,
			recordType: recordTypeFromIP(row.IP),
			target:     row.IP,
		})
	}
	return records, nil
}

func (d *dnsmasqPlugin) encodeRecord(ep *endpoint.Endpoint) ([]byte, error) {
	return d.encodeHost(ep, "")
}

func (d *dnsmasqPlugin) encodeHost(ep *endpoint.Endpoint, descr string) ([]byte, error) {
	hostname, domain := splitFQDN(ep.DNSName)

	var body dnsmasqAddBody
	body.Host.Host = hostname
	body.Host.Domain = domain
	body.Host.IP = ep.Targets[0]
	body.Host.Descr = descr

	return json.Marshal(body)
}

// Dnsmasq stores CNAMEs as a comma-separated cnames list on the host entry they
// point at, rendered into dnsmasq.conf as "cname=<aliases>,<target fqdn>".
// Managing one is therefore a read-modify-write of the target entry, and a
// CNAME cannot exist without a host entry to hang it off.

// splitCnames parses a cnames list, dropping blanks and surrounding whitespace.
func splitCnames(list string) []string {
	names := make([]string, 0, 4)
	for _, name := range strings.Split(list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// fetchRows retrieves the raw host rows, which carry the cnames column that the
// normalized record type does not.
func (d *dnsmasqPlugin) fetchRows(c *httpClient) ([]dnsmasqSearchRow, error) {
	resp, err := c.search(d.searchPath())
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	var decoded dnsmasqSearchResponse
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return nil, err
	}
	return decoded.Rows, nil
}

func (d *dnsmasqPlugin) listCNAMEs(c *httpClient, records []record) ([]record, error) {
	rows, err := d.fetchRows(c)
	if err != nil {
		return nil, err
	}

	var cnames []record
	for _, row := range rows {
		target := joinFQDN(row.Host, row.Domain)
		for _, name := range splitCnames(row.Cnames) {
			hostname, domain := splitFQDN(name)
			cnames = append(cnames, record{
				// There is no id of its own; the uuid is the entry this hangs off.
				uuid:       row.UUID,
				hostname:   hostname,
				domain:     domain,
				recordType: "CNAME",
				target:     target,
			})
		}
	}
	return cnames, nil
}

// listOwnership returns the registry TXT records held in entry descriptions.
func (d *dnsmasqPlugin) listOwnership(c *httpClient) ([]record, error) {
	rows, err := d.fetchRows(c)
	if err != nil {
		return nil, err
	}

	var records []record
	for _, row := range rows {
		_, owned := parseDescr(row.Descr)
		for name, content := range owned {
			hostname, domain := splitFQDN(name)
			records = append(records, record{
				uuid:       row.UUID,
				hostname:   hostname,
				domain:     domain,
				recordType: "TXT",
				target:     `"` + content + `"`,
			})
		}
	}
	return records, nil
}

// without returns names with every occurrence of drop removed.
func without(names []string, drop string) []string {
	kept := make([]string, 0, len(names))
	for _, name := range names {
		if name != drop {
			kept = append(kept, name)
		}
	}
	return kept
}
