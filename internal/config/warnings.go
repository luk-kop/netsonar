package config

import (
	"fmt"
	"math"
	"time"
)

// MTUTimeoutWarnings reports targets whose timeout is below the conservative
// packet-attempt budget. cfg must have defaults applied and pass validation,
// as returned by LoadConfig. The function neither logs nor changes cfg.
func MTUTimeoutWarnings(cfg *Config) []string {
	var warnings []string
	for _, target := range cfg.Targets {
		if target.ProbeType != ProbeTypeMTU {
			continue
		}
		opts := target.ProbeOpts
		budget := opts.MTUPerAttemptTimeout
		overflow := false
		for _, factor := range []int{opts.MTURetries, len(opts.ICMPPayloadSizes) + 1} {
			if budget > time.Duration(math.MaxInt64)/time.Duration(factor) {
				budget = time.Duration(math.MaxInt64)
				overflow = true
				break
			}
			budget *= time.Duration(factor)
		}
		if !overflow && target.Timeout >= budget {
			continue
		}
		budgetText := budget.String()
		if overflow {
			budgetText = ">" + budgetText
		}
		warnings = append(warnings, fmt.Sprintf(
			"target %q: MTU timeout %s is below the conservative attempt budget %s; the probe may finish as inconclusive (DNS and execution overhead are not included)",
			target.Name, target.Timeout, budgetText))
	}
	return warnings
}
