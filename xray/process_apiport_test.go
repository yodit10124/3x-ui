package xray

import (
	"errors"
	"testing"
)

// The per-start api port must never be the historical fixed
// 62789 or the template-configured port, and allocation failure
// must surface as an error (fail closed), not a fallback.
func TestSelectAPIPortExcludesKnownPorts(t *testing.T) {
	candidates := []int{62789, 62000, 45871}
	i := 0
	port, err := selectAPIPort(62000, func() (int, error) {
		p := candidates[i]
		i++
		return p, nil
	})
	if err != nil {
		t.Fatalf("selectAPIPort: %v", err)
	}
	if port != 45871 {
		t.Fatalf("port = %d, want 45871", port)
	}
}

func TestSelectAPIPortExhausted(t *testing.T) {
	if _, err := selectAPIPort(62789, func() (int, error) { return 62789, nil }); err == nil {
		t.Fatal("expected error when every candidate is excluded")
	}
}

func TestSelectAPIPortCandidateError(t *testing.T) {
	want := errors.New("boom")
	if _, err := selectAPIPort(62789, func() (int, error) { return 0, want }); !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

func TestAllocateAPIPortReal(t *testing.T) {
	port, err := allocateAPIPort(62789)
	if err != nil {
		t.Fatalf("allocateAPIPort: %v", err)
	}
	if port <= 0 || port > 65535 || port == 62789 {
		t.Fatalf("port = %d, want a valid non-62789 port", port)
	}
}
