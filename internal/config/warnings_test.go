package config

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func TestMTUTimeoutWarnings_EffectiveConfig(t *testing.T) {
	tests := []struct {
		name           string
		agentSettings  string
		targetSettings string
		wantBudget     string
	}{
		{name: "inherited_defaults", wantBudget: "42s"},
		{name: "equal_budget", targetSettings: "    timeout: 42s\n"},
		{name: "above_budget", targetSettings: "    timeout: 45s\n"},
		{
			name:           "agent_payload_sizes",
			agentSettings:  "  default_icmp_payload_sizes: [1472, 1372]\n",
			targetSettings: "    timeout: 17s\n",
			wantBudget:     "18s",
		},
		{
			name:           "target_options",
			targetSettings: "    timeout: 8s\n    probe_opts:\n      icmp_payload_sizes: [1472, 1372]\n      mtu_retries: 2\n      mtu_per_attempt_timeout: 1500ms\n",
			wantBudget:     "9s",
		},
		{
			name:           "sanity_included",
			targetSettings: "    timeout: 3s\n    probe_opts:\n      icmp_payload_sizes: [1472]\n      mtu_retries: 1\n",
			wantBudget:     "4s",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			yaml := fmt.Sprintf(`agent:
  default_interval: 300s
  default_timeout: 30s
%stargets:
  - name: mtu-budget
    address: 127.0.0.1
    probe_type: mtu
%s`, tt.agentSettings, tt.targetSettings)
			cfg, err := LoadConfig(writeConfigFile(t, yaml))
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			warnings := MTUTimeoutWarnings(cfg)
			if tt.wantBudget == "" {
				if len(warnings) != 0 {
					t.Fatalf("unexpected warnings: %v", warnings)
				}
				return
			}
			if len(warnings) != 1 {
				t.Fatalf("warnings = %v, want one", warnings)
			}
			for _, text := range []string{`target "mtu-budget"`, cfg.Targets[0].Timeout.String(), "budget " + tt.wantBudget, "may finish as inconclusive", "DNS and execution overhead"} {
				if !strings.Contains(warnings[0], text) {
					t.Errorf("warning %q missing %q", warnings[0], text)
				}
			}
		})
	}
}

func TestMTUTimeoutWarnings_OnePerMTUTarget(t *testing.T) {
	cfg, err := LoadConfig(writeConfigFile(t, `agent:
  default_interval: 300s
  default_timeout: 30s
targets:
  - name: first-mtu
    address: 127.0.0.1
    probe_type: mtu
  - name: icmp-only
    address: 127.0.0.1
    probe_type: icmp
  - name: second-mtu
    address: 127.0.0.1
    probe_type: mtu
`))
	if err != nil {
		t.Fatal(err)
	}
	warnings := MTUTimeoutWarnings(cfg)
	if len(warnings) != 2 || !strings.Contains(warnings[0], "first-mtu") || !strings.Contains(warnings[1], "second-mtu") {
		t.Fatalf("warnings = %v, want one per MTU target in config order", warnings)
	}
}

func TestMTUTimeoutWarnings_BudgetOverflow(t *testing.T) {
	for _, retries := range []int{1, 3} {
		t.Run(fmt.Sprintf("retries_%d", retries), func(t *testing.T) {
			// With one retry the size count overflows; with three, retries do.
			cfg := &Config{Targets: []TargetConfig{{
				Name: "large-budget", ProbeType: ProbeTypeMTU,
				Timeout: time.Duration(math.MaxInt64),
				ProbeOpts: ProbeOptions{
					ICMPPayloadSizes:     []int{1472, 1372},
					MTURetries:           retries,
					MTUPerAttemptTimeout: time.Duration(math.MaxInt64 / 2),
				},
			}}}
			warnings := MTUTimeoutWarnings(cfg)
			if len(warnings) != 1 || !strings.Contains(warnings[0], "budget >"+time.Duration(math.MaxInt64).String()) {
				t.Fatalf("warnings = %v, want an overflowing-budget warning", warnings)
			}
		})
	}
}
