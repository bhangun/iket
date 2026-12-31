package backendpool

import (
	"errors"
	"fmt"
	"testing"
)

func TestRoundRobinSelectorCyclesInConfiguredOrder(t *testing.T) {
	selector := &RoundRobinSelector{}
	backends := []Backend{{ID:"a", Endpoint:"http://a"}, {ID:"b", Endpoint:"http://b"}, {ID:"c", Endpoint:"http://c"}}
	for i, want := range []string{"a", "b", "c", "a", "b"} {
		got, err := selector.Select(backends)
		if err != nil { t.Fatalf("Select() error = %v", err) }
		if got.ID != want { t.Fatalf("selection %d = %q, want %q", i, got.ID, want) }
	}
}

func TestWeightedRoundRobinHonorsWeights(t *testing.T) {
	selector := &WeightedRoundRobinSelector{}
	backends := []Backend{{ID:"primary", Endpoint:"http://primary", Weight:3}, {ID:"secondary", Endpoint:"http://secondary", Weight:1}}
	counts := map[string]int{}
	for i:=0; i<8; i++ {
		got, err := selector.Select(backends)
		if err != nil { t.Fatalf("Select() error = %v", err) }
		counts[got.ID]++
	}
	if counts["primary"] != 6 || counts["secondary"] != 2 { t.Fatalf("weighted selections = %#v, want primary=6 secondary=2", counts) }
}

func TestWeightedSelectorKeepsStateWhenEndpointChanges(t *testing.T) {
	selector := &WeightedRoundRobinSelector{}
	initial := []Backend{{ID:"stable-a", Endpoint:"http://old-a", Weight:2}, {ID:"stable-b", Endpoint:"http://b", Weight:1}}
	for i:=0; i<3; i++ { if _, err := selector.Select(initial); err != nil { t.Fatal(err) } }
	updated := []Backend{{ID:"stable-a", Endpoint:"http://new-a", Weight:2}, {ID:"stable-b", Endpoint:"http://b", Weight:1}}
	got, err := selector.Select(updated)
	if err != nil { t.Fatal(err) }
	if got.ID != "stable-a" || got.Endpoint != "http://new-a" { t.Fatalf("selection = %#v, expected updated endpoint with stable identity", got) }
}

func TestSelectorRejectsInvalidCandidates(t *testing.T) {
	tests := []struct { name string; backends []Backend }{
		{name:"missing ID", backends:[]Backend{{Endpoint:"http://a"}}},
		{name:"missing endpoint", backends:[]Backend{{ID:"a"}}},
		{name:"negative weight", backends:[]Backend{{ID:"a", Endpoint:"http://a", Weight:-1}}},
		{name:"duplicate ID", backends:[]Backend{{ID:"a", Endpoint:"http://a"}, {ID:"a", Endpoint:"http://b"}}},
	}
	for _, test := range tests { t.Run(test.name, func(t *testing.T) {
		_, err := (&RoundRobinSelector{}).Select(test.backends)
		if !errors.Is(err, ErrInvalidBackend) { t.Fatalf("Select() error = %v, want ErrInvalidBackend", err) }
	}) }
}

func TestSelectorRejectsEmptyPool(t *testing.T) {
	_, err := (&RoundRobinSelector{}).Select(nil)
	if !errors.Is(err, ErrNoBackends) { t.Fatalf("Select() error = %v, want ErrNoBackends", err) }
}

func TestSelectorRejectsOversizedCandidateSet(t *testing.T) {
	backends := make([]Backend, MaxBackendCandidates+1)
	for i := range backends {
		backends[i] = Backend{ID: fmt.Sprintf("backend-%d", i), Endpoint: fmt.Sprintf("http://backend-%d", i), Weight: 1}
	}
	_, err := (&WeightedRoundRobinSelector{}).Select(backends)
	if !errors.Is(err, ErrInvalidBackend) {
		t.Fatalf("Select() error = %v, want ErrInvalidBackend for more than %d candidates", err, MaxBackendCandidates)
	}
}
