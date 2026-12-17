//go:build integration

package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"

	"netsonar/internal/config"
	"netsonar/internal/metrics"
	"netsonar/internal/scheduler"
)

func TestIntegration_DNSMatchClearedAfterNXDOMAIN(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var missing, repliedNXDOMAIN atomic.Bool
	ready := make(chan struct{})
	server := dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }}
	server.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(req)
		if missing.Load() {
			reply.Rcode = dns.RcodeNameError
		} else {
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 1)}}
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Errorf("DNS reply: %v", err)
		} else if reply.Rcode == dns.RcodeNameError {
			repliedNXDOMAIN.Store(true)
		}
	})
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			t.Errorf("serve DNS: %v", err)
		}
	}()
	<-ready
	t.Cleanup(func() { _ = server.Shutdown() })
	target := config.TargetConfig{Name: "changing-dns", Address: "change.test.", ProbeType: config.ProbeTypeDNS, Interval: 200 * time.Millisecond, Timeout: 150 * time.Millisecond, ProbeOpts: config.ProbeOptions{DNSServer: pc.LocalAddr().String(), DNSExpectedResults: []string{"192.0.2.1"}}}
	cfg := config.Config{Targets: []config.TargetConfig{target}}
	exporter := metrics.NewMetricsExporter(config.CollectTagKeys(&cfg), metrics.ExporterOptions{})
	mux := http.NewServeMux()
	mux.Handle("/metrics", exporter.Handler())
	endpoint := httptest.NewServer(mux)
	defer endpoint.Close()
	sched := scheduler.New(exporter, newProber)
	sched.Start(t.Context(), cfg)
	defer sched.Stop()

	waitForResult := func(want float64, wantMatch bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		for ctx.Err() == nil {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.URL+"/metrics", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := endpoint.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			parser := expfmt.NewTextParser(model.LegacyValidation)
			families, err := parser.TextToMetricFamilies(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			value := func(name string) (float64, bool) {
				for _, m := range families[name].GetMetric() {
					if metricLabels(m)["target_name"] == target.Name {
						return m.GetGauge().GetValue(), true
					}
				}
				return 0, false
			}
			success, observed := value("probe_success")
			match, present := value("probe_dns_result_match")
			if observed && success == want && present == wantMatch && (!present || match == 1) && (wantMatch || repliedNXDOMAIN.Load()) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for probe_success=%v and match series present=%v", want, wantMatch)
	}
	waitForResult(1, true)
	missing.Store(true)
	waitForResult(0, false)
}
