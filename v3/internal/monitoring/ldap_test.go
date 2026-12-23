package monitoring

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glauth/ldap"
	"github.com/rs/zerolog"
	"go.uber.org/mock/gomock"
)

//go:generate mockgen -build_flags=--mod=mod -package monitoring -destination ./mock_interfaces.go -source=./interfaces.go

func TestNewLDAPMonitorWatcherRunsOnASchedule(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	mockMonitor := NewMockMonitorInterface(ctrl)
	mockLDAPServer := NewMockLDAPServerInterface(ctrl)

	stats := ldap.Stats{}

	mockLDAPServer.EXPECT().SetStats(true).Times(1)
	mockLDAPServer.EXPECT().GetStats().MinTimes(1).Return(stats)
	mockMonitor.EXPECT().SetLDAPMetric(map[string]string{"type": "conns"}, float64(0)).MinTimes(1)
	mockMonitor.EXPECT().SetLDAPMetric(map[string]string{"type": "binds"}, float64(0)).MinTimes(1)
	mockMonitor.EXPECT().SetLDAPMetric(map[string]string{"type": "unbinds"}, float64(0)).MinTimes(1)
	mockMonitor.EXPECT().SetLDAPMetric(map[string]string{"type": "searches"}, float64(0)).MinTimes(1)

	saved := syncInterval
	syncInterval = time.Millisecond
	defer func() { syncInterval = saved }()

	logger := zerolog.Nop()
	NewLDAPMonitorWatcher(mockLDAPServer, mockMonitor, &logger)

	// allow goroutine to start and ticker to tick
	time.Sleep(50 * time.Millisecond)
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
