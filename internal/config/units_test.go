package config

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSize(t *testing.T) {
	cases := []struct {
		in   string
		want Size
		out  string // MarshalJSON; empty: error expected
	}{
		{`"0"`, 0, `"0"`},
		{`"1024"`, 1024, `"1K"`},
		{`"1500"`, 1500, `"1500"`},
		{`"16M"`, 16 << 20, `"16M"`},
		{`"2047M"`, 2047 << 20, `"2047M"`},
		{`"1024M"`, 1 << 30, `"1G"`},
		{`"32G"`, 32 << 30, `"32G"`},
		{`"8589934591G"`, 8589934591 << 30, `"8589934591G"`},
		{`"8589934592G"`, 0, ""}, // overflows
		{`"1.5G"`, 0, ""},
		{`"-1M"`, 0, ""},
		{`"1g"`, 0, ""},
		{`"1T"`, 0, ""},
		{`"G"`, 0, ""},
		{`""`, 0, ""},
		{`"1 G"`, 0, ""},
		{`1024`, 0, ""},
	}
	for _, c := range cases {
		var s Size
		err := json.Unmarshal([]byte(c.in), &s)
		if c.out == "" {
			if err == nil {
				t.Errorf("%s: no error, got %d", c.in, s)
			}
			continue
		}
		if err != nil || s != c.want {
			t.Errorf("%s = %d, %v; want %d", c.in, s, err, c.want)
			continue
		}
		if b, _ := json.Marshal(s); string(b) != c.out {
			t.Errorf("%s marshals as %s, want %s", c.in, b, c.out)
		}
	}
}

func TestDuration(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
		out  string
	}{
		{`"2h"`, 2 * time.Hour, `"2h"`},
		{`"60s"`, time.Minute, `"1m"`},
		{`"90s"`, 90 * time.Second, `"90s"`},
		{`"200ms"`, 200 * time.Millisecond, `"200ms"`},
		{`"1h30m"`, 90 * time.Minute, `"90m"`},
		{`"8760h"`, 8760 * time.Hour, `"8760h"`},
		{`"1500us"`, 1500 * time.Microsecond, `"1.5ms"`},
		{`"0s"`, 0, ""},
		{`"-1h"`, 0, ""},
		{`"2"`, 0, ""},
		{`"2d"`, 0, ""},
		{`7200`, 0, ""},
	}
	for _, c := range cases {
		var d Duration
		err := json.Unmarshal([]byte(c.in), &d)
		if c.out == "" {
			if err == nil {
				t.Errorf("%s: no error, got %v", c.in, time.Duration(d))
			}
			continue
		}
		if err != nil || time.Duration(d) != c.want {
			t.Errorf("%s = %v, %v; want %v", c.in, time.Duration(d), err, c.want)
			continue
		}
		if b, _ := json.Marshal(d); string(b) != c.out {
			t.Errorf("%s marshals as %s, want %s", c.in, b, c.out)
		}
	}
}

// FuzzSize checks that any input either fails or round-trips through MarshalJSON.
func FuzzSize(f *testing.F) {
	for _, s := range []string{`"0"`, `"16M"`, `"2047M"`, `"8589934592G"`, `"1.5G"`, `"-1"`, `1`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		var s Size
		if json.Unmarshal([]byte(in), &s) != nil {
			return
		}
		if s < 0 {
			t.Fatalf("%s gave a negative size", in)
		}
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		var back Size
		if err := json.Unmarshal(b, &back); err != nil || back != s {
			t.Fatalf("%s: %s reads back as %d, %v", in, b, back, err)
		}
	})
}

// FuzzDuration checks that any input either fails or gives a positive duration that round-trips.
func FuzzDuration(f *testing.F) {
	for _, s := range []string{`"2h"`, `"1h30m"`, `"200ms"`, `"0s"`, `"-1h"`, `"1.5us"`, `7`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		var d Duration
		if json.Unmarshal([]byte(in), &d) != nil {
			return
		}
		if d <= 0 {
			t.Fatalf("%s gave %v", in, time.Duration(d))
		}
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var back Duration
		if err := json.Unmarshal(b, &back); err != nil || back != d {
			t.Fatalf("%s: %s reads back as %v, %v", in, b, time.Duration(back), err)
		}
	})
}
