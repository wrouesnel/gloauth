package tracing

import (
	"bytes"
	"context"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.18.0"
)

func TestNewConfig(t *testing.T) {
	logger := zerolog.Nop()
	c := NewConfig(true, "grpc:4317", "http:4318", &logger)
	if !c.Enabled || c.OtelGRPCEndpoint != "grpc:4317" || c.OtelHTTPEndpoint != "http:4318" || c.Logger != &logger {
		t.Errorf("NewConfig() = %+v", c)
	}
}

func TestDisabledTracerDoesNotRecord(t *testing.T) {
	logger := zerolog.Nop()
	tracer := NewTracer(NewConfig(false, "", "", &logger))
	_, span := tracer.Start(context.Background(), "op")
	defer span.End()
	if span.IsRecording() {
		t.Error("a disabled tracer records spans")
	}
}

func TestEnabledTracersRecord(t *testing.T) {
	logger := zerolog.Nop()
	for name, cfg := range map[string]*Config{
		"stdout": NewConfig(true, "", "", &logger),
		"grpc":   NewConfig(true, "127.0.0.1:1", "", &logger),
		"http":   NewConfig(true, "", "127.0.0.1:1", &logger),
	} {
		t.Run(name, func(t *testing.T) {
			tracer := NewTracer(cfg)
			if tracer == nil {
				t.Fatal("NewTracer() = nil")
			}
			_, span := tracer.Start(context.Background(), "op")
			defer span.End()
			if !span.IsRecording() || !span.SpanContext().IsValid() {
				t.Error("an enabled tracer doesn't record spans")
			}
		})
	}
}

func TestTracerExporterError(t *testing.T) {
	var logs bytes.Buffer
	logger := zerolog.New(&logs)
	if tracer := NewTracer(NewConfig(true, "%zz", "", &logger)); tracer != nil {
		t.Error("NewTracer() with an unusable endpoint isn't nil")
	}
	if !strings.Contains(logs.String(), "unable to initialize tracing exporter") {
		t.Errorf("logs = %s", logs.String())
	}
}

func attributes(res *resource.Resource) map[attribute.Key]string {
	m := map[attribute.Key]string{}
	for _, kv := range res.Attributes() {
		m[kv.Key] = kv.Value.String()
	}
	return m
}

func withBuildInfo(t *testing.T, info *debug.BuildInfo, ok bool) {
	t.Helper()
	saved := readBuildInfo
	readBuildInfo = func() (*debug.BuildInfo, bool) { return info, ok }
	t.Cleanup(func() { readBuildInfo = saved })
}

func TestBuildResource(t *testing.T) {
	tracer := new(Tracer)
	withBuildInfo(t, &debug.BuildInfo{
		Path:     "github.com/wrouesnel/gloauth/v3",
		Main:     debug.Module{Path: "github.com/wrouesnel/gloauth/v3"},
		Settings: []debug.BuildSetting{{Key: "GOOS", Value: "linux"}, {Key: "vcs.revision", Value: "abc123"}},
	}, true)

	got := attributes(tracer.buildResource("svc"))
	if got[semconv.ServiceNameKey] != "svc" || got["git_sha"] != "abc123" || got["app"] != "github.com/wrouesnel/gloauth/v3" {
		t.Errorf("resource = %v", got)
	}
	// Without a service name, the binary's path names it.
	if got := attributes(tracer.buildResource("")); got[semconv.ServiceNameKey] != "github.com/wrouesnel/gloauth/v3" {
		t.Errorf("resource without a service name = %v", got)
	}

	withBuildInfo(t, &debug.BuildInfo{}, true)
	if got := attributes(tracer.buildResource("svc")); got["git_sha"] != "n/a" {
		t.Errorf("resource without a revision = %v", got)
	}

	withBuildInfo(t, nil, false)
	if got := attributes(tracer.buildResource("svc")); got[semconv.ServiceNameKey] != "svc" || got[semconv.ServiceVersionKey] != "n/a" {
		t.Errorf("resource without build info = %v", got)
	}
}
