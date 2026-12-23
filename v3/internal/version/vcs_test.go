package version

import (
	"runtime/debug"
	"testing"
)

func withBuildInfo(t *testing.T, info *debug.BuildInfo, ok bool) {
	t.Helper()
	saved := readBuildInfo
	readBuildInfo = func() (*debug.BuildInfo, bool) { return info, ok }
	t.Cleanup(func() { readBuildInfo = saved })
}

func TestGetVersionWithoutBuildInfo(t *testing.T) {
	withBuildInfo(t, nil, false)
	if got, want := GetVersion(), "\ngloauth\nNon-release build"; got != want {
		t.Errorf("GetVersion() = %q, want %q", got, want)
	}
}

func TestGetVersionRelease(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "abc123"},
		{Key: "vcs.time", Value: "2026-12-24T00:00:00Z"},
		{Key: "vcs.modified", Value: "false"},
		{Key: "GOOS", Value: "linux"},
	}}, true)
	want := "gloauth " + Version + "\nBuild time: 2026-12-24T00:00:00Z\nCommit: abc123"
	if got := GetVersion(); got != want {
		t.Errorf("GetVersion() = %q, want %q", got, want)
	}
}

func TestGetVersionModified(t *testing.T) {
	withBuildInfo(t, &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.modified", Value: "true"},
	}}, true)
	want := "gloauth\nNon-release build based on tag " + Version + "\nBuild time: unknown\nCommit: unknown"
	if got := GetVersion(); got != want {
		t.Errorf("GetVersion() = %q, want %q", got, want)
	}
}

func TestGetVersionOfThisBuild(t *testing.T) {
	if got := GetVersion(); got == "" {
		t.Error("GetVersion() is empty")
	}
}
