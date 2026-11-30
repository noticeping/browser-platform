package backupsink

import (
	"context"
	"io"
	"strconv"
	"strings"
)

type Sink interface {
	Put(ctx context.Context, browserID string, stateSeq uint64, srcPath string, sha256Hex string) error
	Get(ctx context.Context, browserID string, stateSeq uint64, dst io.Writer) error
	Prune(ctx context.Context, browserID string, keep int) error
}

type SeqLister interface {
	ListSeqs(ctx context.Context, scopeID string) ([]uint64, error)
}

type ScopeLister interface {
	ListScopes(ctx context.Context) ([]string, error)
}

func parseSeqName(name string) (uint64, bool) {
	if len(name) != len("seq-")+20+len(".bpbundle") || !strings.HasPrefix(name, "seq-") || !strings.HasSuffix(name, ".bpbundle") {
		return 0, false
	}
	digits := name[len("seq-") : len(name)-len(".bpbundle")]
	for _, digit := range digits {
		if digit < '0' || digit > '9' {
			return 0, false
		}
	}
	seq, err := strconv.ParseUint(digits, 10, 64)
	return seq, err == nil
}
