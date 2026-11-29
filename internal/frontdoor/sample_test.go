package frontdoor

import "testing"

// The first ten unauthenticated rejections are logged, then one in a hundred.
func TestUnauthenticatedLogSampling(t *testing.T) {
	f := &Front{}
	logged := 0
	for i := 0; i < 1000; i++ {
		if f.sampleUnauth() {
			logged++
		}
	}
	if logged != 20 { // 10, then every 100th of 11..1000: 100, 200, ... 1000
		t.Fatalf("logged %d of 1000", logged)
	}
}
