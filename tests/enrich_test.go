package tests

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctkqiang/warden/internal/enrich"
	"github.com/ctkqiang/warden/internal/i18n"
)

// TestEnrichProviders 用本地假 API 验证四个提供方的状态机，
// 不发真实外部请求（CI 与离线环境都能跑）。
func TestEnrichProviders(t *testing.T) {
	var rdapCalls atomic.Int32
	var shodanCalls atomic.Int32

	mux := http.NewServeMux()

	mux.HandleFunc("/ip/", func(writer http.ResponseWriter, request *http.Request) {
		rdapCalls.Add(1)
		_, _ = writer.Write([]byte(`{"handle":"47.98.12.0 - 47.98.12.255","name":"ALIBABA-CN","country":"CN","startAddress":"47.98.12.0","endAddress":"47.98.12.255","ipVersion":"v4"}`))
	})

	mux.HandleFunc("/domain/", func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"ldhName":"mingrenx.cn","status":["active"]}`))
	})

	mux.HandleFunc("/shodan/", func(writer http.ResponseWriter, request *http.Request) {
		shodanCalls.Add(1)
		_, _ = writer.Write([]byte(`{"ip":"47.98.12.34","ports":[80,443],"hostnames":["c2.example"],"vulns":["CVE-2021-44228"]}`))
	})

	mux.HandleFunc("/threatbook", func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"response_code":0,"data":{"47.98.12.34":{"severity":"high","confidence_level":"high"}}}`))
	})

	mux.HandleFunc("/fofa", func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"error":false,"size":1,"results":[["47.98.12.34:443","47.98.12.34","443"]]}`))
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	endpoints := enrich.Endpoints{
		Shodan:     server.URL + "/shodan",
		RDAPIP:     server.URL + "/ip",
		RDAPDomain: server.URL + "/domain",
		ThreatBook: server.URL + "/threatbook",
		FOFA:       server.URL + "/fofa",
	}

	config := enrich.Config{ShodanInternetDB: true}
	service := enrich.NewWithEndpoints(config, endpoints, 2*time.Second)

	report, err := service.Enrich(context.Background(), "47.98.12.34", i18n.EN)
	if err != nil {
		t.Fatalf("enrich ip: %v", err)
	}

	if report.Type != "ip" {
		t.Errorf("type = %q", report.Type)
	}

	status := make(map[string]string, 4)
	names := make([]string, 0, 4)

	for _, provider := range report.Providers {
		status[provider.Name] = string(provider.Status)
		names = append(names, provider.Name)
	}

	if status["apnic_rdap"] != "ok" || status["shodan_internetdb"] != "ok" {
		t.Errorf("provider statuses = %v", status)
	}

	if status["threatbook"] != "disabled" || status["fofa"] != "disabled" {
		t.Errorf("providers without keys must be disabled: %v", status)
	}

	// 结果必须按名字稳定排序。
	for index := 1; index < len(names); index++ {
		if names[index-1] > names[index] {
			t.Errorf("providers not sorted: %v", names)
			break
		}
	}

	// 缓存：10 分钟内重复查询不再打外部 API。
	before := rdapCalls.Load()

	if _, err := service.Enrich(context.Background(), "47.98.12.34", i18n.EN); err != nil {
		t.Fatalf("cached enrich: %v", err)
	}

	if rdapCalls.Load() != before {
		t.Errorf("enrichment cache miss: rdap calls %d -> %d", before, rdapCalls.Load())
	}

	// 域名目标不跑 Shodan（它只支持 IP）。
	domainReport, err := service.Enrich(context.Background(), "mingrenx.cn", i18n.EN)
	if err != nil {
		t.Fatalf("enrich domain: %v", err)
	}

	for _, provider := range domainReport.Providers {
		if provider.Name == "shodan_internetdb" {
			t.Error("shodan should not run for a domain target")
		}
	}

	if domainReport.Type != "domain" {
		t.Errorf("domain type = %q", domainReport.Type)
	}

	// 无效目标。
	if _, err := service.Enrich(context.Background(), "not an indicator", i18n.EN); err == nil {
		t.Error("expected error for an invalid target")
	}
}

// TestEnrichWithCommercialKeys 验证配了 Key 后 ThreatBook / FOFA 会真正调用。
func TestEnrichWithCommercialKeys(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/threatbook", func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			t.Errorf("threatbook method = %s, want POST", request.Method)
		}

		if err := request.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}

		if request.Form.Get("apikey") != "tb-key" {
			t.Errorf("missing apikey in form")
		}

		_, _ = writer.Write([]byte(`{"response_code":0,"data":{}}`))
	})
	mux.HandleFunc("/fofa", func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Query().Get("key") != "fofa-key" {
			t.Errorf("missing fofa key")
		}

		if !strings.HasPrefix(request.URL.Query().Get("qbase64"), "aX") && request.URL.Query().Get("qbase64") == "" {
			t.Errorf("missing qbase64 query")
		}

		_, _ = writer.Write([]byte(`{"error":false,"results":[]}`))
	})
	mux.HandleFunc("/ip/", func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"handle":"test"}`))
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	endpoints := enrich.Endpoints{
		RDAPIP:     server.URL + "/ip",
		RDAPDomain: server.URL + "/ip",
		ThreatBook: server.URL + "/threatbook",
		FOFA:       server.URL + "/fofa",
		Shodan:     server.URL + "/shodan",
	}

	config := enrich.Config{
		ShodanInternetDB: false,
		ThreatBookKey:    "tb-key",
		FOFAEmail:        "analyst@example.com",
		FOFAKey:          "fofa-key",
	}

	service := enrich.NewWithEndpoints(config, endpoints, 2*time.Second)

	report, err := service.Enrich(context.Background(), "8.8.8.8", i18n.EN)
	if err != nil {
		t.Fatalf("enrich: %v", err)
	}

	for _, provider := range report.Providers {
		switch provider.Name {
		case "threatbook", "fofa":
			if provider.Status != "ok" {
				t.Errorf("%s status = %s (%s)", provider.Name, provider.Status, provider.Error)
			}
		}
	}
}
