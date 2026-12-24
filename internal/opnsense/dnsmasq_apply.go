package opnsense

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	log "github.com/sirupsen/logrus"
	"sigs.k8s.io/external-dns/endpoint"
	"sigs.k8s.io/external-dns/plan"
)

// Dnsmasq applies a whole change set itself rather than one record at a time,
// because a record, its aliases and their ownership all live on one host entry.
// Writing them together means a record is never stored without its ownership,
// which would leave external-dns unable to update or delete it.

// dnsmasqChanges is one side of a change set, split by how it is stored.
type dnsmasqChanges struct {
	hosts     []*endpoint.Endpoint // A and AAAA
	cnames    []*endpoint.Endpoint
	ownership []ownershipRecord
}

func (d *dnsmasqPlugin) classify(endpoints []*endpoint.Endpoint) (dnsmasqChanges, error) {
	var out dnsmasqChanges
	for _, ep := range endpoints {
		switch ep.RecordType {
		case "A", "AAAA":
			out.hosts = append(out.hosts, ep)
		case "CNAME":
			out.cnames = append(out.cnames, ep)
		default:
			o, ok, err := newOwnershipRecord(ep)
			if err != nil {
				return out, err
			}
			if !ok {
				log.Warnf("applyChanges: %s records are not supported by the dnsmasq plugin, skipping %s",
					ep.RecordType, ep.DNSName)
				continue
			}
			out.ownership = append(out.ownership, o)
		}
	}
	return out, nil
}

// ownershipFor returns the ownership in the change set that describes a record.
func (ch dnsmasqChanges) ownershipFor(fqdn, recordType string) ownership {
	owned := ownership{}
	for _, o := range ch.ownership {
		if o.describes(fqdn, recordType) {
			owned[o.name] = o.content
		}
	}
	return owned
}

// dnsmasqSession applies changes against a snapshot of the host entries, which
// it keeps in step with the writes it makes.
type dnsmasqSession struct {
	d    *dnsmasqPlugin
	c    *httpClient
	rows []dnsmasqSearchRow
}

func (d *dnsmasqPlugin) applyChanges(c *httpClient, changes *plan.Changes) error {
	create, err := d.classify(changes.Create)
	if err != nil {
		return err
	}
	updateOld, err := d.classify(changes.UpdateOld)
	if err != nil {
		return err
	}
	updateNew, err := d.classify(changes.UpdateNew)
	if err != nil {
		return err
	}
	remove, err := d.classify(changes.Delete)
	if err != nil {
		return err
	}

	rows, err := d.fetchRows(c)
	if err != nil {
		return err
	}
	s := &dnsmasqSession{d: d, c: c, rows: rows}

	// Aliases go before the records they point at, and arrive after them.
	for _, ep := range remove.cnames {
		if err := s.deleteCNAME(ep, remove); err != nil {
			return err
		}
	}
	for _, ep := range remove.hosts {
		if err := s.deleteHost(ep, remove); err != nil {
			return err
		}
	}
	for _, ep := range create.hosts {
		if err := s.putHost(ep, create, ownership{}, false); err != nil {
			return err
		}
	}
	for _, ep := range updateNew.hosts {
		stale := updateOld.ownershipFor(ep.DNSName, ep.RecordType)
		if err := s.putHost(ep, updateNew, stale, true); err != nil {
			return err
		}
	}
	for _, ep := range create.cnames {
		if err := s.putCNAME(ep, create, false); err != nil {
			return err
		}
	}
	for _, ep := range updateNew.cnames {
		if err := s.putCNAME(ep, updateNew, true); err != nil {
			return err
		}
	}
	return nil
}

// findHost returns the entry holding the A or AAAA record for a name, or nil.
func (s *dnsmasqSession) findHost(fqdn, recordType string) *dnsmasqSearchRow {
	hostname, domain := splitFQDN(fqdn)
	for i, row := range s.rows {
		if row.Host == hostname && row.Domain == domain && recordTypeFromIP(row.IP) == recordType {
			return &s.rows[i]
		}
	}
	return nil
}

// findAlias returns the entry listing a name among its cnames, or nil.
func (s *dnsmasqSession) findAlias(fqdn string) *dnsmasqSearchRow {
	for i, row := range s.rows {
		if slices.Contains(splitCnames(row.Cnames), fqdn) {
			return &s.rows[i]
		}
	}
	return nil
}

// putHost creates an A or AAAA record, or updates it in place so that the rest
// of its entry, including its aliases, survives.
//
// An existing record is only changed when update is set, meaning external-dns
// has established that it owns it. Otherwise it is left entirely alone: giving
// it ownership would let external-dns delete something it did not create.
func (s *dnsmasqSession) putHost(ep *endpoint.Endpoint, ch dnsmasqChanges, stale ownership, update bool) error {
	wanted := ch.ownershipFor(ep.DNSName, ep.RecordType)

	row := s.findHost(ep.DNSName, ep.RecordType)
	if row == nil {
		return s.addHost(ep, formatDescr("", wanted))
	}
	if !update {
		log.Debugf("putHost: %s record for %s already exists (uuid=%s), leaving it", ep.RecordType, ep.DNSName, row.UUID)
		return nil
	}

	fields := map[string]string{}
	if ip := ep.Targets[0]; ip != row.IP {
		fields["ip"] = ip
	}
	if descr := reown(row.Descr, stale, wanted); descr != row.Descr {
		fields["descr"] = descr
	}
	return s.setHost(row, fields)
}

// putCNAME creates an alias, or moves it to a new target. As with putHost, an
// existing alias is only touched when update is set.
func (s *dnsmasqSession) putCNAME(ep *endpoint.Endpoint, ch dnsmasqChanges, update bool) error {
	wanted := ch.ownershipFor(ep.DNSName, "CNAME")

	current := s.findAlias(ep.DNSName)
	if current != nil && !update {
		log.Debugf("putCNAME: %s already exists on entry %s, leaving it", ep.DNSName, current.UUID)
		return nil
	}

	targetFQDN := strings.TrimSuffix(ep.Targets[0], ".")
	target := s.findHost(targetFQDN, "A")
	if target == nil {
		target = s.findHost(targetFQDN, "AAAA")
	}
	if target == nil {
		return fmt.Errorf("cannot create CNAME %s: no A or AAAA record exists for target %s", ep.DNSName, targetFQDN)
	}

	// Carry over whatever ownership the old entry held, unless replaced.
	if current != nil && current.UUID != target.UUID {
		held := s.aliasOwnership(current, ep.DNSName, ch)
		if len(wanted) == 0 {
			wanted = held
		}
		if err := s.removeAlias(current, ep.DNSName, held); err != nil {
			return err
		}
	}

	fields := map[string]string{}
	if names := splitCnames(target.Cnames); !slices.Contains(names, ep.DNSName) {
		fields["cnames"] = strings.Join(append(names, ep.DNSName), ",")
	}
	if descr := reown(target.Descr, nil, wanted); descr != target.Descr {
		fields["descr"] = descr
	}
	return s.setHost(target, fields)
}

// aliasOwnership picks out the ownership an entry holds for one of its aliases.
func (s *dnsmasqSession) aliasOwnership(row *dnsmasqSearchRow, alias string, ch dnsmasqChanges) ownership {
	_, owned := parseDescr(row.Descr)
	held := ownership{}
	for name, content := range ch.ownershipFor(alias, "CNAME") {
		if _, ok := owned[name]; ok {
			held[name] = content
		}
	}
	return held
}

func (s *dnsmasqSession) removeAlias(row *dnsmasqSearchRow, alias string, stale ownership) error {
	fields := map[string]string{"cnames": strings.Join(without(splitCnames(row.Cnames), alias), ",")}
	if descr := reown(row.Descr, stale, nil); descr != row.Descr {
		fields["descr"] = descr
	}
	return s.setHost(row, fields)
}

func (s *dnsmasqSession) deleteCNAME(ep *endpoint.Endpoint, ch dnsmasqChanges) error {
	row := s.findAlias(ep.DNSName)
	if row == nil {
		log.Debugf("deleteCNAME: no entry aliases %s, skipping", ep.DNSName)
		return nil
	}
	return s.removeAlias(row, ep.DNSName, ch.ownershipFor(ep.DNSName, "CNAME"))
}

// deleteHost removes an A or AAAA record. Deleting an entry also deletes every
// alias and DHCP reservation on it, so an entry carrying either is kept and
// only loses its ownership, which hands it back to whoever manages it by hand.
func (s *dnsmasqSession) deleteHost(ep *endpoint.Endpoint, ch dnsmasqChanges) error {
	row := s.findHost(ep.DNSName, ep.RecordType)
	if row == nil {
		log.Debugf("deleteHost: no matching %s record found for %s, skipping", ep.RecordType, ep.DNSName)
		return nil
	}

	if row.Cnames != "" || row.HWAddr != "" || row.ClientID != "" {
		log.Warnf("deleteHost: keeping %s, its entry also has aliases or a DHCP reservation; releasing ownership",
			ep.DNSName)
		fields := map[string]string{}
		if descr := reown(row.Descr, ch.ownershipFor(ep.DNSName, ep.RecordType), nil); descr != row.Descr {
			fields["descr"] = descr
		}
		return s.setHost(row, fields)
	}

	uuid := row.UUID
	if err := s.c.mutate(s.d.delPath(uuid), []byte(emptyJSONObject)); err != nil {
		return err
	}
	s.rows = slices.DeleteFunc(s.rows, func(r dnsmasqSearchRow) bool { return r.UUID == uuid })
	return nil
}

// reown rewrites the ownership in a description, keeping the human-written text.
func reown(descr string, stale, wanted ownership) string {
	text, owned := parseDescr(descr)
	for name := range stale {
		delete(owned, name)
	}
	for name, content := range wanted {
		owned[name] = content
	}
	return formatDescr(text, owned)
}

func (s *dnsmasqSession) addHost(ep *endpoint.Endpoint, descr string) error {
	body, err := s.d.encodeHost(ep, descr)
	if err != nil {
		return err
	}

	log.Debugf("addHost: POST %s body: %s", s.d.addPath(), string(body))

	resp, err := s.c.doRequest(http.MethodPost, s.d.addPath(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	var result apiResult
	if err := decodeResult(resp.Body, s.d.addPath(), &result); err != nil {
		return err
	}

	hostname, domain := splitFQDN(ep.DNSName)
	s.rows = append(s.rows, dnsmasqSearchRow{
		UUID: result.UUID, Host: hostname, Domain: domain, IP: ep.Targets[0], Descr: descr,
	})
	return nil
}

// setHost changes the given fields of an entry. OPNsense leaves fields absent
// from the request untouched.
func (s *dnsmasqSession) setHost(row *dnsmasqSearchRow, fields map[string]string) error {
	if len(fields) == 0 {
		return nil
	}

	body, err := json.Marshal(map[string]map[string]string{"host": fields})
	if err != nil {
		return err
	}

	log.Debugf("setHost: POST %s body: %s", dnsmasqSetHostPath+row.UUID, string(body))

	if err := s.c.mutate(dnsmasqSetHostPath+row.UUID, body); err != nil {
		return err
	}

	if v, ok := fields["ip"]; ok {
		row.IP = v
	}
	if v, ok := fields["cnames"]; ok {
		row.Cnames = v
	}
	if v, ok := fields["descr"]; ok {
		row.Descr = v
	}
	return nil
}
