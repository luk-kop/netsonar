// Package resolvconf reads nameserver addresses used by DNS probes and diagnostics.
package resolvconf

import (
	"net/netip"
	"strings"
)

// Nameservers returns usable IP literals in file order and any rejected entries.
func Nameservers(data string) (valid, invalid []string) {
	for line := range strings.SplitSeq(data, "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "nameserver" {
			continue
		}
		if len(fields) == 1 {
			invalid = append(invalid, "(missing address)")
			continue
		}
		host := fields[1]
		if _, err := netip.ParseAddr(host); err != nil {
			invalid = append(invalid, host)
			continue
		}
		valid = append(valid, host)
	}
	return valid, invalid
}
