package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Size is a number of bytes, written in JSON as a string: digits, optionally followed by K, M or G (powers of 1024).
// There are no fractions and no negatives.
type Size int64

var sizeUnits = []struct {
	suffix string
	bytes  int64
}{{"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}}

// UnmarshalJSON reads a size such as "2047M".
func (s *Size) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return errors.New("a size is a string, such as \"1G\"")
	}
	digits, mult := text, int64(1)
	for _, u := range sizeUnits {
		if d, ok := strings.CutSuffix(text, u.suffix); ok {
			digits, mult = d, u.bytes
			break
		}
	}
	if digits == "" || strings.TrimLeft(digits, "0123456789") != "" {
		return errors.New("a size is digits followed by K, M or G, or by nothing for bytes")
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n > math.MaxInt64/mult {
		return errors.New("the size is too large")
	}
	*s = Size(n * mult)
	return nil
}

// MarshalJSON writes the size with the largest unit that divides it exactly.
func (s Size) MarshalJSON() ([]byte, error) {
	for _, u := range sizeUnits {
		if s != 0 && int64(s)%u.bytes == 0 {
			return json.Marshal(strconv.FormatInt(int64(s)/u.bytes, 10) + u.suffix)
		}
	}
	return json.Marshal(strconv.FormatInt(int64(s), 10))
}

// Duration is a time.Duration greater than zero, written in JSON as a string time.ParseDuration reads, such as "2h".
type Duration time.Duration

// UnmarshalJSON reads a duration such as "15m".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return errors.New("a duration is a string, such as \"2h\"")
	}
	v, err := time.ParseDuration(text)
	if err != nil {
		return errors.New("a duration is a number with a unit: ms, s, m or h")
	}
	if v <= 0 {
		return errors.New("a duration must be greater than zero")
	}
	*d = Duration(v)
	return nil
}

var durationUnits = []struct {
	suffix string
	unit   time.Duration
}{{"h", time.Hour}, {"m", time.Minute}, {"s", time.Second}, {"ms", time.Millisecond}}

// MarshalJSON writes the duration with the largest unit that divides it exactly.
func (d Duration) MarshalJSON() ([]byte, error) {
	for _, u := range durationUnits {
		if d != 0 && time.Duration(d)%u.unit == 0 {
			return json.Marshal(fmt.Sprintf("%d%s", time.Duration(d)/u.unit, u.suffix))
		}
	}
	return json.Marshal(time.Duration(d).String())
}
