package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"netsonar/internal/config"
	"netsonar/internal/metrics"
	"netsonar/internal/probe"
	"netsonar/internal/scheduler"
)

func TestParseLogLevel(t *testing.T) {
	cases := []struct {
		in   string
		want slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"error", slog.LevelError},
		{"", slog.LevelInfo},
		{"unknown", slog.LevelInfo},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			if got := parseLogLevel(tc.in); got != tc.want {
				t.Errorf("parseLogLevel(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// TestConfigureLogger_UpdatesLevelVarAtomically exercises configureLogger
// directly through agentLogLevel.Level() without touching slog.Default(),
// so the test does not leak global logger state to other tests.
func TestConfigureLogger_UpdatesLevelVarAtomically(t *testing.T) {
	original := agentLogLevel.Level()
	t.Cleanup(func() { agentLogLevel.Set(original) })

	cases := []struct {
		level string
		want  slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"error", slog.LevelError},
		{"debug", slog.LevelDebug},
	}
	for _, tc := range cases {
		configureLogger(tc.level)
		if got := agentLogLevel.Level(); got != tc.want {
			t.Errorf("after configureLogger(%q): agentLogLevel.Level() = %v, want %v", tc.level, got, tc.want)
		}
	}
}

// TestSetupLogger_WiresLevelVarIntoDefaultHandler verifies the one-shot
// startup path: handler is created once, bound to agentLogLevel, and the
// default logger honors subsequent level changes without re-setup.
func TestSetupLogger_WiresLevelVarIntoDefaultHandler(t *testing.T) {
	originalDefault := slog.Default()
	originalLevel := agentLogLevel.Level()
	t.Cleanup(func() {
		slog.SetDefault(originalDefault)
		agentLogLevel.Set(originalLevel)
	})

	ctx := context.Background()

	setupLogger("warn", "text")
	if got := agentLogLevel.Level(); got != slog.LevelWarn {
		t.Fatalf("after setupLogger(warn): level = %v, want warn", got)
	}

	// Change level through configureLogger (the reload path). The default
	// handler installed by setupLogger must observe the new level without
	// any further handler swap.
	configureLogger("debug")
	if !slog.Default().Enabled(ctx, slog.LevelDebug) {
		t.Errorf("default logger should be enabled for LevelDebug after configureLogger(debug)")
	}
	if slog.Default().Enabled(ctx, slog.LevelDebug-1) {
		t.Errorf("default logger should not be enabled below LevelDebug")
	}

	configureLogger("error")
	if slog.Default().Enabled(ctx, slog.LevelWarn) {
		t.Errorf("default logger should not be enabled for LevelWarn after configureLogger(error)")
	}
	if !slog.Default().Enabled(ctx, slog.LevelError) {
		t.Errorf("default logger should be enabled for LevelError after configureLogger(error)")
	}
}

func TestSetupLogger_FormatSelection(t *testing.T) {
	originalDefault := slog.Default()
	originalLevel := agentLogLevel.Level()
	originalStderr := os.Stderr
	t.Cleanup(func() {
		slog.SetDefault(originalDefault)
		agentLogLevel.Set(originalLevel)
		os.Stderr = originalStderr
	})

	cases := []struct {
		name       string
		format     string
		wantPrefix string
	}{
		{name: "text", format: "text", wantPrefix: "time="},
		{name: "json", format: "json", wantPrefix: "{"},
		{name: "unknown-falls-back-to-text", format: "bogus", wantPrefix: "time="},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatalf("pipe: %v", err)
			}
			os.Stderr = w

			setupLogger("info", tc.format)
			slog.Info("format probe", "k", "v")
			_ = w.Close()

			var buf bytes.Buffer
			if _, err := buf.ReadFrom(r); err != nil {
				t.Fatalf("read log output: %v", err)
			}
			_ = r.Close()

			got := strings.TrimSpace(buf.String())
			if !strings.HasPrefix(got, tc.wantPrefix) {
				t.Fatalf("log output prefix = %q, want prefix %q; full output: %q", got, tc.wantPrefix, got)
			}
		})
	}
}

func TestNewHTTPServer_HasTimeouts(t *testing.T) {
	exporter := metrics.NewMetricsExporter(nil, metrics.ExporterOptions{})
	srv := newHTTPServer(":9275", "/metrics", exporter)

	if srv.ReadHeaderTimeout != 5*time.Second {
		t.Errorf("ReadHeaderTimeout = %s, want 5s", srv.ReadHeaderTimeout)
	}
	if srv.ReadTimeout != 10*time.Second {
		t.Errorf("ReadTimeout = %s, want 10s", srv.ReadTimeout)
	}
	if srv.WriteTimeout != 10*time.Second {
		t.Errorf("WriteTimeout = %s, want 10s", srv.WriteTimeout)
	}
	if srv.IdleTimeout != 60*time.Second {
		t.Errorf("IdleTimeout = %s, want 60s", srv.IdleTimeout)
	}
}

func TestNewHTTPMux_Healthz(t *testing.T) {
	exporter := metrics.NewMetricsExporter(nil, metrics.ExporterOptions{})
	handler := newHTTPMux("/metrics", exporter)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if rec.Body.String() != "ok\n" {
		t.Fatalf("body = %q, want ok newline", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
}

func TestNewHTTPMux_Readyz(t *testing.T) {
	exporter := metrics.NewMetricsExporter(nil, metrics.ExporterOptions{})
	handler := newHTTPMux("/metrics", exporter)

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if rec.Body.String() != "ok\n" {
		t.Fatalf("body = %q, want ok newline", rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q, want text/plain", ct)
	}
}

func TestNewProber_CoversAllValidProbeTypes(t *testing.T) {
	expected := map[config.ProbeType]reflect.Type{
		config.ProbeTypeTCP:          reflect.TypeOf(&probe.TCPProber{}),
		config.ProbeTypeHTTP:         reflect.TypeOf(&probe.HTTPProber{}),
		config.ProbeTypeICMP:         reflect.TypeOf(&probe.ICMPProber{}),
		config.ProbeTypeMTU:          reflect.TypeOf(&probe.MTUProber{}),
		config.ProbeTypeDNS:          reflect.TypeOf(&probe.DNSProber{}),
		config.ProbeTypeTLSCert:      reflect.TypeOf(&probe.TLSCertProber{}),
		config.ProbeTypeHTTPBody:     reflect.TypeOf(&probe.HTTPBodyProber{}),
		config.ProbeTypeProxyConnect: reflect.TypeOf(&probe.ProxyProber{}),
	}

	if len(expected) != len(config.ValidProbeTypes) {
		t.Fatalf("expected table has %d entries, ValidProbeTypes has %d", len(expected), len(config.ValidProbeTypes))
	}

	for probeType := range config.ValidProbeTypes {
		t.Run(string(probeType), func(t *testing.T) {
			target := config.TargetConfig{
				Name:      "test",
				Address:   "example.com:443",
				ProbeType: probeType,
			}

			gotType := reflect.TypeOf(newProber(target))
			wantType, ok := expected[probeType]
			if !ok {
				t.Fatalf("missing expected prober type for %q", probeType)
			}
			if gotType != wantType {
				t.Fatalf("newProber(%q) returned %v, want %v", probeType, gotType, wantType)
			}
		})
	}
}

func TestNewProber_PanicsForUnknownProbeType(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for unknown probe type")
		}
	}()

	_ = newProber(config.TargetConfig{
		Name:      "test",
		Address:   "example.com:443",
		ProbeType: config.ProbeType("bogus"),
	})
}

func TestLogConfigWarnings(t *testing.T) {
	originalDefault := slog.Default()
	t.Cleanup(func() { slog.SetDefault(originalDefault) })
	var output bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	cfg := &config.Config{Targets: []config.TargetConfig{{
		Name: "mtu-budget", ProbeType: config.ProbeTypeMTU, Timeout: 30 * time.Second,
		ProbeOpts: config.ProbeOptions{
			ICMPPayloadSizes:     config.DefaultICMPPayloadSizes,
			MTURetries:           config.DefaultMTURetries,
			MTUPerAttemptTimeout: config.DefaultMTUPerAttemptTimeout,
		},
	}}}
	logConfigWarnings(cfg)
	if got := output.String(); strings.Count(got, "level=WARN") != 1 || !strings.Contains(got, "conservative attempt budget 42s") || !strings.Contains(got, "mtu-budget") {
		t.Fatalf("unexpected warning log: %s", got)
	}
}

func TestHandleReload_MTUTimeoutWarnings(t *testing.T) {
	originalDefault := slog.Default()
	originalLevel := agentLogLevel.Level()
	t.Cleanup(func() {
		slog.SetDefault(originalDefault)
		agentLogLevel.Set(originalLevel)
	})
	for _, scenario := range []string{"accepted", "rejected", "invalid"} {
		t.Run(scenario, func(t *testing.T) {
			data := `agent:
  default_interval: 300s
  default_timeout: 30s
  log_level: warn
targets:
  - name: mtu-budget
    address: 127.0.0.1
    probe_type: mtu
`
			if scenario == "invalid" {
				data = "targets: ["
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: agentLogLevel})))
			// Accepted reload must apply the new warn level before logging warnings.
			configureLogger("warn")
			if scenario == "accepted" {
				configureLogger("error")
			}
			startup := startupSettings{logFormat: "text", listenAddr: ":9275", metricsPath: "/metrics"}
			if scenario == "rejected" {
				startup.logFormat = "json"
			}
			exporter := metrics.NewMetricsExporter(nil, metrics.ExporterOptions{})
			sched := scheduler.New(exporter, newProber)
			// Exercise reload without starting any real network probes.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			handleReload(ctx, path, sched, exporter, startup)
			sched.Stop()
			wantWarnings := 0
			if scenario == "accepted" {
				wantWarnings = 1
			}
			if got := strings.Count(output.String(), "conservative attempt budget 42s"); got != wantWarnings {
				t.Fatalf("warnings = %d, want %d; logs: %s", got, wantWarnings, output.String())
			}
		})
	}
}
