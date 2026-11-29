package backupsink

import (
	"context"
	"io"
)

type Sink interface {
	Put(ctx context.Context, browserID string, stateSeq uint64, srcPath string, sha256Hex string) error
	Get(ctx context.Context, browserID string, stateSeq uint64, dst io.Writer) error
	Prune(ctx context.Context, browserID string, keep int) error
}
