package monitoring

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glauth/ldap"
	"github.com/rs/zerolog"
	"go.uber.org/mock/gomock"
)

//go:generate mockgen -build_flags=--mod=mod -package monitoring -destination ./mock_interfaces.go -source=./interfaces.go

// fakeLDAP serves fixed statistics, and records whether they were enabled.
type fakeLDAP struct {
	mu      sync.Mutex
	enabled bool
}

func (f *fakeLDAP) SetStats(enable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled = enable
}

func (f *fakeLDAP) GetStats() ldap.Stats {
	return ldap.Stats{Conns: 1, Binds: 2, Unbinds: 3, Searches: 4}
}

// fakeMonitor records the LDAP metrics set, and signals when all four are.
type fakeMonitor struct {
	mu      sync.Mutex
	metrics map[string]float64
	stored  chan struct{}
}

func (f *fakeMonitor) SetResponseTimeMetric(map[string]string, float64) error { return nil }

func (f *fakeMonitor) SetLDAPMetric(tags map[string]string, value float64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.metrics[tags["type"]] = value
	if len(f.metrics) == 4 {
		select {
		case f.stored <- struct{}{}:
		default:
		}
	}
	return nil
}

func TestNewLDAPMonitorWatcherRunsOnASchedule(t *testing.T) {
	saved := syncInterval
	syncInterval = time.Millisecond
	defer func() { syncInterval = saved }()

	server := &fakeLDAP{}
	monitor := &fakeMonitor{metrics: map[string]float64{}, stored: make(chan struct{}, 1)}
	logger := zerolog.Nop()
	NewLDAPMonitorWatcher(server, monitor, &logger)

	server.mu.Lock()
	enabled := server.enabled
	server.mu.Unlock()
	if !enabled {
		t.Error("the watcher didn't turn the server's statistics on")
	}
	select {
	case <-monitor.stored:
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher didn't store the statistics")
	}
	monitor.mu.Lock()
	defer monitor.mu.Unlock()
	want := map[string]float64{"conns": 1, "binds": 2, "unbinds": 3, "searches": 4}
	for kind, value := range want {
		if monitor.metrics[kind] != value {
			t.Errorf("%s = %v, want %v", kind, monitor.metrics[kind], value)
		}
	}
}

func TestStoreMetricsLogsFailures(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockMonitor := NewMockMonitorInterface(ctrl)
	mockLDAPServer := NewMockLDAPServerInterface(ctrl)
	mockLDAPServer.EXPECT().GetStats().Return(ldap.Stats{Conns: 1, Binds: 2, Unbinds: 3, Searches: 4})
	for kind, value := range map[string]float64{"conns": 1, "binds": 2, "unbinds": 3, "searches": 4} {
		mockMonitor.EXPECT().SetLDAPMetric(map[string]string{"type": kind}, value).Return(errors.New("broken"))
	}

	var logs bytes.Buffer
	logger := zerolog.New(&logs)
	w := &LDAPMonitorWatcher{ldap: mockLDAPServer, monitor: mockMonitor, logger: &logger}
	w.storeMetrics()
	if got := strings.Count(logs.String(), "failed to set metric"); got != 4 {
		t.Errorf("logged %d failures, want 4:\n%s", got, logs.String())
	}
}
