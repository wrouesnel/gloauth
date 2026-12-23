package augment_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wrouesnel/gloauth/v3/pkg/augment"
	"github.com/wrouesnel/gloauth/v3/pkg/config"
)

// recorder notes that it ran, and fails with err.
type recorder struct {
	name string
	ran  *[]string
	err  error
}

func (r recorder) Augment(context.Context, *augment.Request) error {
	*r.ran = append(*r.ran, r.name)
	return r.err
}

func init() {
	augment.Register("test-broken", func(config.Backend) (augment.Augmenter, error) {
		return nil, errors.New("misconfigured")
	})
}

func TestRegisterTwicePanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "test-site") {
			t.Fatalf("registering a name twice: %v", r)
		}
	}()
	augment.Register("test-site", nil)
}

func TestNewFactoryFails(t *testing.T) {
	_, err := augment.New(config.Backend{Augment: []string{"test-site", "test-broken"}})
	if err == nil || !strings.Contains(err.Error(), "test-broken: misconfigured") {
		t.Fatalf("a failing factory gave %v", err)
	}
	if names := augment.Names(); !slices.Contains(names, "test-broken") || !slices.IsSorted(names) {
		t.Fatalf("names %v", names)
	}
}

func TestChainStopsAtFirstFailure(t *testing.T) {
	var ran []string
	fail := errors.New("directory unreachable")
	chain := augment.Chain{
		recorder{"first", &ran, nil},
		recorder{"second", &ran, fail},
		recorder{"third", &ran, nil},
	}
	if err := chain.Augment(context.Background(), &augment.Request{}); !errors.Is(err, fail) {
		t.Fatalf("chain returned %v", err)
	}
	if !slices.Equal(ran, []string{"first", "second"}) {
		t.Fatalf("ran %v", ran)
	}

	ran = nil
	if err := chain[:1].Augment(context.Background(), &augment.Request{}); err != nil || len(ran) != 1 {
		t.Fatalf("a chain that succeeds: %v, ran %v", err, ran)
	}
}
