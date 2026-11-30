package backupsink

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type LocalSink struct{ root string }

func NewLocalSink(root string) *LocalSink { return &LocalSink{root: root} }

func (s *LocalSink) Put(ctx context.Context, browserID string, stateSeq uint64, srcPath, _ string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, err := s.browserDir(browserID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	source, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer source.Close()
	temporary, err := os.CreateTemp(dir, ".seq-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if _, err := io.Copy(temporary, source); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, filepath.Join(dir, objectName(stateSeq)))
}

func (s *LocalSink) Get(ctx context.Context, browserID string, stateSeq uint64, dst io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, err := s.browserDir(browserID)
	if err != nil {
		return err
	}
	source, err := os.Open(filepath.Join(dir, objectName(stateSeq)))
	if err != nil {
		return err
	}
	defer source.Close()
	_, err = io.Copy(dst, source)
	return err
}

func (s *LocalSink) ListSeqs(ctx context.Context, scopeID string) ([]uint64, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, err := s.browserDir(scopeID)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return []uint64{}, nil
	}
	if err != nil {
		return nil, err
	}
	seqs := make([]uint64, 0, len(entries))
	for _, entry := range entries {
		seq, ok := parseSeqName(entry.Name())
		if !ok || entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if info.Mode().IsRegular() {
			seqs = append(seqs, seq)
		}
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	return seqs, nil
}

func (s *LocalSink) ListScopes(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(s.root)
	if os.IsNotExist(err) {
		return []string{}, nil
	}
	if err != nil {
		return nil, err
	}
	scopes := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") || !entry.IsDir() {
			continue
		}
		scopes = append(scopes, entry.Name())
	}
	sort.Strings(scopes)
	return scopes, nil
}

func (s *LocalSink) Prune(ctx context.Context, browserID string, keep int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, err := s.browserDir(browserID)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasPrefix(entry.Name(), "seq-") && strings.HasSuffix(entry.Name(), ".bpbundle") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	remove := len(names) - keep
	if remove < 0 {
		remove = 0
	}
	for _, name := range names[:remove] {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func (s *LocalSink) browserDir(browserID string) (string, error) {
	if browserID == "" || browserID == "." || browserID == ".." || strings.ContainsAny(browserID, `/\`) {
		return "", fmt.Errorf("invalid browser ID")
	}
	return filepath.Join(s.root, browserID), nil
}

func objectName(stateSeq uint64) string { return fmt.Sprintf("seq-%020d.bpbundle", stateSeq) }
