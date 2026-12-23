package monitoring

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/rs/zerolog"
)

// withRegistry gives the test a registry of its own as prometheus's default.
func withRegistry(t *testing.T) *prometheus.Registry {
	t.Helper()
	saved := prometheus.DefaultRegisterer
	registry := prometheus.NewRegistry()
	prometheus.DefaultRegisterer = registry
	t.Cleanup(func() { prometheus.DefaultRegisterer = saved })
	return registry
}

// captureLog collects what the standard logger writes during the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func serve(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func collect(c *Collector) map[string]float64 {
	ch := make(chan prometheus.Metric, 100)
	c.Collect(ch)
	close(ch)
	got := map[string]float64{}
	for m := range ch {
		var d dto.Metric
		_ = m.Write(&d)
		name := m.Desc().String()
		name = name[strings.Index(name, `fqName: "`)+len(`fqName: "`):]
		name = name[:strings.Index(name, `"`)]
		for _, l := range d.GetLabel() {
			name += "{" + l.GetName() + "=" + l.GetValue() + "}"
		}
		got[name] = d.GetUntyped().GetValue()
	}
	return got
}

func TestCollectorExportsExpvars(t *testing.T) {
	registry := withRegistry(t)
	logs := captureLog(t)
	url := serve(t, `{
		"proxy": {"up": true, "down": false, "count": 3, "name": "x", "odd": null},
		"proxy_frontend": "not a number",
		"memstats/alloc": 2.5,
		"flag": true,
		"list": [1, 2],
		"nothing": null,
		"unlabelled": {"a": 1},
		"escaped": "a\x41"
	}`)
	c := NewCollector(url)

	c.Describe(make(chan *prometheus.Desc))
	got := collect(c)
	want := map[string]float64{
		"glauth_proxy{metric=up}":    1,
		"glauth_proxy{metric=down}":  0,
		"glauth_proxy{metric=count}": 3,
		"glauth_proxy{metric=name}":  0,
		"glauth_proxy{metric=odd}":   0,
		"memstats_alloc":             2.5,
		"flag":                       1,
	}
	if len(got) != len(want) {
		var names []string
		for name := range got {
			names = append(names, name)
		}
		sort.Strings(names)
		t.Errorf("metrics = %v, want %v", names, want)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %v, want %v", name, got[name], value)
		}
	}
	if !strings.Contains(logs.String(), "unexpected value type") {
		t.Errorf("a null value wasn't logged: %s", logs.String())
	}

	// NewCollector registered it.
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var gathered []string
	for _, f := range families {
		gathered = append(gathered, f.GetName())
	}
	if !strings.Contains(strings.Join(gathered, " "), "glauth_proxy") {
		t.Errorf("the registry gathered %v, without the collector's metrics", gathered)
	}
}

func TestCollectorErrors(t *testing.T) {
	withRegistry(t)
	logs := captureLog(t)

	truncated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("{"))
	}))
	defer truncated.Close()
	refused := httptest.NewServer(http.NotFoundHandler())
	refused.Close()

	for _, tc := range []struct {
		url  string
		want string
	}{
		{url: refused.URL, want: "Error scraping"},
		{url: truncated.URL, want: "Error reading body"},
		{url: serve(t, "not json"), want: "Error unmarshalling json"},
	} {
		logs.Reset()
		if got := collect(NewCollector(tc.url)); len(got) != 0 {
			t.Errorf("%s: metrics = %v", tc.want, got)
		}
		if !strings.Contains(logs.String(), tc.want) {
			t.Errorf("logs = %q, want %q", logs.String(), tc.want)
		}
	}
}

func TestMonitorWithoutMetrics(t *testing.T) {
	m := &Monitor{}
	if err := m.SetLDAPMetric(map[string]string{"type": "x"}, 1); err == nil {
		t.Error("SetLDAPMetric without its metric succeeded")
	}
	if err := m.SetResponseTimeMetric(map[string]string{"operation": "x", "status": "0"}, 1); err == nil {
		t.Error("SetResponseTimeMetric without its metric succeeded")
	}
}

func TestNewMonitorRegistration(t *testing.T) {
	withRegistry(t)
	var logs bytes.Buffer
	logger := zerolog.New(&logs)

	NewMonitor(&logger)
	if logs.Len() != 0 {
		t.Errorf("registering on a fresh registry logged: %s", logs.String())
	}
	NewMonitor(&logger)
	if got := strings.Count(logs.String(), "metric already registered"); got != 2 {
		t.Errorf("registering again logged %q", logs.String())
	}

	// Other metrics already have the names.
	registry := withRegistry(t)
	for _, name := range []string{"tcp_response_time_seconds", "ldap_metric"} {
		registry.MustRegister(prometheus.NewGauge(prometheus.GaugeOpts{Name: name, Help: "other"}))
	}
	logs.Reset()
	NewMonitor(&logger)
	if got := strings.Count(logs.String(), "metric could not be registered"); got != 2 {
		t.Errorf("registering over other metrics logged %q", logs.String())
	}
}

func TestAPIServesMetrics(t *testing.T) {
	mux := http.NewServeMux()
	NewAPI(zerolog.Nop()).RegisterEndpoints(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "go_goroutines") {
		t.Errorf("/metrics = %d %s", rec.Code, rec.Body.String())
	}
}
