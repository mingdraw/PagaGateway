package gateway

import (
	"cmp"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var (
	invalidTarget = errors.New("allowed_targets must contain \"*\" or valid host/CIDR/wildcard:port rules")
	validDomain   = regexp.MustCompile("^[a-z0-9_-]+(\\.[a-z0-9_-]+)*$")
)

type portRange struct{ lo, hi uint16 }
type ports []portRange

// Preserve the union of overlapping ranges while making both bounds monotone.
func (p ports) index() {
	if len(p) < 2 {
		return
	}
	slices.SortFunc(p, func(a, b portRange) int { return cmp.Compare(a.lo, b.lo) })
	for i := 1; i < len(p); i++ {
		p[i].hi = max(p[i].hi, p[i-1].hi)
	}
}

func (p ports) allows(port uint16) bool {
	if len(p) > 1 {
		p = p[sort.Search(len(p), func(i int) bool { return p[i].hi >= port }):]
	}
	return len(p) != 0 && p[0].lo <= port && port <= p[0].hi
}

func parsePorts(text string) (portRange, error) {
	if text == "*" {
		return portRange{1, 65535}, nil
	}
	first, last, span := strings.Cut(text, "-")
	lo, err := strconv.ParseUint(first, 10, 16)
	if err != nil || first[0] == '0' {
		return portRange{}, invalidTarget
	}
	hi := lo
	if span {
		hi, err = strconv.ParseUint(last, 10, 16)
		if err != nil || lo > hi || last[0] == '0' {
			return portRange{}, invalidTarget
		}
	}
	return portRange{uint16(lo), uint16(hi)}, nil
}

// Only configured prefix lengths and actual DNS label boundaries need lookups.
type targetACL struct {
	allowAll          bool
	anyHost           ports
	networks          map[netip.Prefix]ports
	lengths           []int
	domains, suffixes map[string]ports
}

func compileTargetACL(entries []string) (*targetACL, error) {
	if len(entries) == 0 {
		return nil, errors.New("valid id and non-empty allowed_targets are required")
	}
	a := &targetACL{networks: make(map[netip.Prefix]ports), domains: make(map[string]ports), suffixes: make(map[string]ports)}
	for _, entry := range entries {
		if entry == "*" {
			a.allowAll = true
			continue // Still validate every other rule.
		}
		host, text, err := net.SplitHostPort(entry)
		if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n%") {
			return nil, invalidTarget
		}
		r, err := parsePorts(text)
		if err != nil {
			return nil, err
		}
		if host == "*" {
			a.anyHost = append(a.anyHost, r)
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(host, "/") {
			prefix, err = netip.ParsePrefix(host)
			if err != nil {
				return nil, invalidTarget
			}
			prefix = prefix.Masked()
		} else if addr, err := netip.ParseAddr(host); err == nil {
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			name, wildcard := strings.CutPrefix(host, "*.")
			name = strings.TrimSuffix(strings.ToLower(name), ".")
			if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 || !validDomain.MatchString(name) {
				return nil, invalidTarget
			}
			index := a.domains
			if wildcard {
				index = a.suffixes
			}
			index[name] = append(index[name], r)
			continue
		}
		if !slices.Contains(a.lengths, prefix.Bits()) {
			a.lengths = append(a.lengths, prefix.Bits())
		}
		a.networks[prefix] = append(a.networks[prefix], r)
	}
	a.anyHost.index()
	for _, p := range a.networks {
		p.index()
	}
	for _, names := range []map[string]ports{a.domains, a.suffixes} {
		for _, p := range names {
			p.index()
		}
	}
	return a, nil
}

func (a *targetACL) allowed(host string, port uint16) bool {
	if port == 0 || host == "" {
		return false
	}
	if a.allowAll || (len(a.anyHost) != 0 && host != "." && a.anyHost.allows(port)) {
		return !strings.ContainsAny(host, " \t\r\n%")
	}
	if (host[0] >= '0' && host[0] <= '9') || strings.Contains(host, ":") {
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Zone() != "" {
				return false
			}
			for _, bits := range a.lengths {
				if p, err := addr.Prefix(bits); err == nil && a.networks[p].allows(port) {
					return true
				}
			}
			return false
		}
	}
	if (len(a.domains) == 0 && len(a.suffixes) == 0) || strings.ContainsAny(host, " \t\r\n%") {
		return false
	}
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	if a.domains[name].allows(port) {
		return true
	}
	for len(a.suffixes) != 0 {
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			break
		}
		if a.suffixes[rest].allows(port) {
			return true
		}
		name = rest
	}
	return false
}
