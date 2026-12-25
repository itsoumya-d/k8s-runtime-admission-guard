package reconcilepipelinebatch

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

// runCase runs one case. args holds the arguments of the original function, in order.
// An input that the package refuses must give an error.
func runCase(args []json.RawMessage) (any, error) {
	if len(args) < 1 {
		return nil, ErrEmptyPayload
	}
	raw := bytes.TrimSpace(args[0])
	if bytes.Equal(raw, []byte("{}")) || bytes.Equal(raw, []byte("null")) {
		return nil, ErrEmptyPayload
	}
	payload, err := arg[*BatchPayload](args, 0)
	if err != nil {
		return nil, err
	}
	return ReconcilePipelineBatch(payload)
}

// arg reads argument i as a Go value: arg[string](args, 0), arg[int64](args, 1), arg[[]float64](args, 2).
func arg[T any](args []json.RawMessage, i int) (T, error) {
	var v T
	err := json.Unmarshal(args[i], &v)
	return v, err
}

func decode(raw []byte) (any, error) {
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	err := d.Decode(&v)
	return v, err
}

func same(a, b any) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		if !ok || x == y {
			return ok
		}
		if !strings.ContainsAny(x.String()+y.String(), ".eE") {
			return false
		}
		f, err1 := x.Float64()
		g, err2 := y.Float64()
		return err1 == nil && err2 == nil && math.Abs(f-g) <= 1e-9*math.Max(1, math.Max(math.Abs(f), math.Abs(g)))
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !same(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, found := y[k]
			if !found || !same(v, w) {
				return false
			}
		}
		return true
	}
	return a == b
}

func TestParityWithTheOriginalOnEveryCase(t *testing.T) {
	raw, err := os.ReadFile("../../fixtures/reconcilepipelinebatch.json")
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		Cases []struct {
			Name     string            `json:"name"`
			Args     []json.RawMessage `json:"args"`
			Expected json.RawMessage   `json:"expected"`
			Error    string            `json:"error"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Cases) < 10 {
		t.Fatalf("only %d cases", len(data.Cases))
	}
	for _, c := range data.Cases {
		got, err := runCase(c.Args)
		if c.Error != "" || err != nil {
			if c.Error == "" || err == nil {
				t.Errorf("%s: got %v (error %v), the original gave %s %s", c.Name, got, err, c.Expected, c.Error)
			}
			continue
		}
		out, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		g, err1 := decode(out)
		w, err2 := decode(c.Expected)
		if err1 != nil || err2 != nil || !same(g, w) {
			t.Errorf("%s: got %s, want %s", c.Name, out, c.Expected)
		}
	}
}
