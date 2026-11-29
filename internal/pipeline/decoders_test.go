package pipeline

import (
	"errors"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz/lzma"
)

// The decoders' refusals to use more memory are recognised as the decoder limit, and nothing else is.
func TestDecoderFailureIsALimit(t *testing.T) {
	w := &walker{}
	for name, err := range map[string]error{
		"zstd window": zstd.ErrWindowSizeExceeded,
		"zstd size":   zstd.ErrDecoderSizeExceeded,
		"xz":          &lzma.ErrDictSize{Message: "too big"},
	} {
		if got, ok := w.decoderFailure(err).(limitErr); !ok || got.name != limDecoder {
			t.Errorf("%s: %v", name, w.decoderFailure(err))
		}
	}
	other := errors.New("corrupt")
	if w.decoderFailure(other) != other {
		t.Error("another error is returned as it is")
	}
}
