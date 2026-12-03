package capsule

import (
	"archive/tar"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"browser-platform/v3/internal/osutil"
	"github.com/klauspost/compress/zstd"
)

const chunkAADDomain = "bpbundle-v1-chunk"

var skippedProfileNames = map[string]struct{}{
	"Cache": {}, "Code Cache": {}, "GPUCache": {}, "DawnCache": {},
	"Downloads":     {},
	"GrShaderCache": {}, "ShaderCache": {}, "Crashpad": {}, "cache2": {},
	"startupCache": {}, "SingletonLock": {}, "SingletonSocket": {},
	"SingletonCookie": {}, ".parentlock": {}, "lock": {},
}

var defaultLimits = Limits{MaxBytes: 2 << 30, MaxFiles: 50000, MaxPathLen: 1024}

func writeArchive(w io.Writer, profileDir string, sessionFiles map[string][]byte, manifest Manifest, dek, nonce []byte, encodedHeader []byte) error {
	reader, writer := io.Pipe()
	archiveErr := make(chan error, 1)
	go func() {
		enc, err := zstd.NewWriter(writer, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(8<<20))
		if err == nil {
			tarWriter := tar.NewWriter(enc)
			err = writeTar(tarWriter, profileDir, sessionFiles, manifest)
			if closeErr := tarWriter.Close(); err == nil {
				err = closeErr
			}
			if closeErr := enc.Close(); err == nil {
				err = closeErr
			}
		}
		archiveErr <- err
		writer.CloseWithError(err)
	}()
	archiveErrValue := writeEncryptedChunks(w, reader, dek, nonce, encodedHeader)
	reader.Close()
	encodeErr := <-archiveErr
	if archiveErrValue != nil {
		return archiveErrValue
	}
	return encodeErr
}

func writeTar(tarWriter *tar.Writer, profileDir string, sessionFiles map[string][]byte, manifest Manifest) error {
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	if err := writeTarFile(tarWriter, "manifest.json", manifestBytes, 0o600, time.Time{}); err != nil {
		return err
	}
	sessions := make([]string, 0, len(sessionFiles))
	for name := range sessionFiles {
		if !isLocalArchivePath(name) || strings.HasPrefix(name, "session/") || strings.HasPrefix(name, "profile/") || name == "manifest.json" {
			return fmt.Errorf("invalid session filename %q", name)
		}
		sessions = append(sessions, name)
	}
	sort.Strings(sessions)
	for _, name := range sessions {
		if err := writeTarFile(tarWriter, "session/"+name, sessionFiles[name], 0o600, time.Time{}); err != nil {
			return err
		}
	}
	return filepath.WalkDir(profileDir, func(name string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(profileDir, name)
		if err != nil {
			return err
		}
		if rel == "." {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			return writeTarDirectory(tarWriter, "profile/", info)
		}
		if _, skip := skippedProfileNames[entry.Name()]; skip {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() && !info.Mode().IsRegular() {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			return writeTarDirectory(tarWriter, "profile/"+rel+"/", info)
		}
		file, err := os.Open(name)
		if err != nil {
			return err
		}
		header := &tar.Header{Name: "profile/" + rel, Typeflag: tar.TypeReg, Mode: int64(info.Mode().Perm()), Size: info.Size(), ModTime: info.ModTime()}
		if err := tarWriter.WriteHeader(header); err != nil {
			file.Close()
			return err
		}
		_, copyErr := io.CopyN(tarWriter, file, info.Size())
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}

func writeTarFile(w *tar.Writer, name string, content []byte, mode int64, modified time.Time) error {
	if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(content)), ModTime: modified}); err != nil {
		return err
	}
	_, err := w.Write(content)
	return err
}

func writeTarDirectory(w *tar.Writer, name string, info os.FileInfo) error {
	return w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: int64(info.Mode().Perm()), ModTime: info.ModTime()})
}

func writeEncryptedChunks(w io.Writer, compressed io.Reader, dek, baseNonce, encodedHeader []byte) error {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	headerHash := sha256.Sum256(encodedHeader)
	plain := make([]byte, ChunkSize)
	for index := uint64(0); ; index++ {
		n, readErr := io.ReadFull(compressed, plain)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		final := byte(0)
		if readErr != nil {
			final = 1
		}
		chunkNonce := makeChunkNonce(baseNonce, index)
		aad := makeChunkAAD(headerHash[:], index, final)
		ciphertext := aead.Seal(nil, chunkNonce, plain[:n], aad)
		if err := binary.Write(w, binary.BigEndian, uint32(len(ciphertext))); err != nil {
			return err
		}
		if _, err := w.Write(ciphertext); err != nil {
			return err
		}
		if final == 1 {
			return nil
		}
	}
}

type chunkReader struct {
	r         io.Reader
	aead      cipher.AEAD
	hash      []byte
	baseNonce []byte
	index     uint64
	plain     []byte
	final     bool
	failed    error
}

type byteLimitReader struct {
	r      io.Reader
	remain int64
}

func (r *byteLimitReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if r.remain <= 0 {
		var probe [1]byte
		n, err := r.r.Read(probe[:])
		if n > 0 {
			return 0, errors.New("archive exceeds streaming byte limit")
		}
		return 0, err
	}
	if int64(len(dst)) > r.remain {
		dst = dst[:r.remain]
	}
	n, err := r.r.Read(dst)
	r.remain -= int64(n)
	return n, err
}

func (r *chunkReader) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if len(r.plain) > 0 {
		n := copy(dst, r.plain)
		r.plain = r.plain[n:]
		return n, nil
	}
	if r.failed != nil {
		return 0, r.failed
	}
	if r.final {
		return 0, io.EOF
	}
	var size uint32
	if err := binary.Read(r.r, binary.BigEndian, &size); err != nil {
		r.failed = err
		return 0, err
	}
	if size < uint32(r.aead.Overhead()) || size > ChunkSize+uint32(r.aead.Overhead()) {
		r.failed = errors.New("invalid ciphertext chunk length")
		return 0, r.failed
	}
	ciphertext := make([]byte, size)
	if _, err := io.ReadFull(r.r, ciphertext); err != nil {
		r.failed = err
		return 0, err
	}
	nonce := makeChunkNonce(r.baseNonce, r.index)
	plain, err := r.aead.Open(nil, nonce, ciphertext, makeChunkAAD(r.hash, r.index, 0))
	if err != nil {
		plain, err = r.aead.Open(nil, nonce, ciphertext, makeChunkAAD(r.hash, r.index, 1))
		if err != nil {
			r.failed = errors.New("capsule chunk authentication failed")
			return 0, r.failed
		}
		var trailing [1]byte
		if _, trailingErr := io.ReadFull(r.r, trailing[:]); trailingErr != io.EOF {
			r.failed = errors.New("data follows final capsule chunk")
			return 0, r.failed
		}
		r.final = true
	}
	r.index++
	r.plain = plain
	return r.Read(dst)
}

func (r *chunkReader) finish() error {
	if len(r.plain) > 0 {
		return errors.New("data follows the compressed archive")
	}
	for !r.final {
		var extra [1]byte
		n, err := r.Read(extra[:])
		if n > 0 {
			return errors.New("data follows the compressed archive")
		}
		if err == io.EOF && r.final {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func makeChunkNonce(base []byte, index uint64) []byte {
	nonce := append([]byte(nil), base...)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], index)
	for i := range counter {
		nonce[len(nonce)-len(counter)+i] ^= counter[i]
	}
	return nonce
}

func makeChunkAAD(headerHash []byte, index uint64, final byte) []byte {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], index)
	aad := make([]byte, 0, len(chunkAADDomain)+len(headerHash)+len(counter)+1)
	aad = append(aad, chunkAADDomain...)
	aad = append(aad, headerHash...)
	aad = append(aad, counter[:]...)
	return append(aad, final)
}

func newArchiveReader(r io.Reader, hdr PublicHeader, encoded, dek []byte) (*zstd.Decoder, *chunkReader, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	headerHash := sha256.Sum256(encoded)
	chunks := &chunkReader{r: r, aead: aead, hash: headerHash[:], baseNonce: hdr.StreamBaseNonce}
	zstdReader, err := zstd.NewReader(chunks, zstd.WithDecoderMaxWindow(8<<20), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, nil, err
	}
	return zstdReader, chunks, nil
}

func inspectArchiveManifest(r io.Reader, hdr PublicHeader, encoded, dek []byte) (Manifest, error) {
	zstdReader, _, err := newArchiveReader(r, hdr, encoded, dek)
	if err != nil {
		return Manifest{}, err
	}
	defer zstdReader.Close()
	tarReader := tar.NewReader(zstdReader)
	manifestHeader, err := tarReader.Next()
	if err != nil {
		return Manifest{}, err
	}
	if manifestHeader.Name != "manifest.json" || manifestHeader.Typeflag != tar.TypeReg && manifestHeader.Typeflag != tar.TypeRegA {
		return Manifest{}, errors.New("manifest.json must be the first archive entry")
	}
	if manifestHeader.Size < 0 || manifestHeader.Size > 4<<20 {
		return Manifest{}, errors.New("capsule manifest exceeds size limit")
	}
	manifestBytes, err := io.ReadAll(io.LimitReader(tarReader, 4<<20+1))
	if err != nil {
		return Manifest{}, err
	}
	if len(manifestBytes) > 4<<20 {
		return Manifest{}, errors.New("capsule manifest exceeds size limit")
	}
	return decodeManifest(manifestBytes, hdr.BrowserID)
}

func decodeManifest(manifestBytes []byte, browserID string) (Manifest, error) {
	decoder := json.NewDecoder(bytes.NewReader(manifestBytes))
	decoder.DisallowUnknownFields()
	var manifest Manifest
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, err
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return Manifest{}, errors.New("invalid manifest JSON")
	}
	if manifest.BrowserID != browserID {
		return Manifest{}, errors.New("manifest browser ID does not match public header")
	}
	return manifest, nil
}

func openArchive(r io.Reader, hdr PublicHeader, encoded, dek []byte, dstProfileDir string, limits Limits) (OpenResult, error) {
	if limits.MaxBytes <= 0 {
		limits.MaxBytes = defaultLimits.MaxBytes
	}
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = defaultLimits.MaxFiles
	}
	if limits.MaxPathLen <= 0 {
		limits.MaxPathLen = defaultLimits.MaxPathLen
	}
	archiveAllowance := int64(64 << 20)
	if limits.MaxFiles < int(archiveAllowance/1024) {
		archiveAllowance = int64(limits.MaxFiles) * 1024
	}
	maxArchiveBytes := int64(math.MaxInt64)
	if limits.MaxBytes <= math.MaxInt64-archiveAllowance {
		maxArchiveBytes = limits.MaxBytes + archiveAllowance
	}
	profileParent := filepath.Dir(dstProfileDir)
	if err := os.MkdirAll(profileParent, 0o700); err != nil {
		return OpenResult{}, err
	}
	stagingDir, err := os.MkdirTemp(profileParent, ".bp-staging-*")
	if err != nil {
		return OpenResult{}, err
	}
	defer os.RemoveAll(stagingDir)
	if err := osutil.EnsurePrivateDir(stagingDir); err != nil {
		return OpenResult{}, err
	}
	root, err := os.OpenRoot(stagingDir)
	if err != nil {
		return OpenResult{}, err
	}
	defer root.Close()
	zstdReader, chunks, err := newArchiveReader(r, hdr, encoded, dek)
	if err != nil {
		return OpenResult{}, err
	}
	defer zstdReader.Close()
	guardedArchive := &byteLimitReader{r: zstdReader, remain: maxArchiveBytes}
	tarReader := tar.NewReader(guardedArchive)
	result := OpenResult{SessionFiles: make(map[string][]byte)}
	seen := make(map[string]struct{})
	directoryModes := make(map[string]os.FileMode)
	var totalBytes int64
	fileCount := 0
	manifestSeen := false
	profileRootMode := os.FileMode(0o700)
	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return OpenResult{}, err
		}
		if len(header.Name) > limits.MaxPathLen || !isLocalArchivePath(header.Name) {
			return OpenResult{}, errors.New("invalid archive path")
		}
		name := path.Clean(header.Name)
		if _, duplicate := seen[name]; duplicate {
			return OpenResult{}, errors.New("duplicate archive path")
		}
		seen[name] = struct{}{}
		fileCount++
		if fileCount > limits.MaxFiles || header.Size < 0 || header.Size > limits.MaxBytes-totalBytes {
			return OpenResult{}, errors.New("archive exceeds extraction limits")
		}
		totalBytes += header.Size
		if !manifestSeen {
			if name != "manifest.json" || header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
				return OpenResult{}, errors.New("manifest.json must be the first archive entry")
			}
			manifestBytes, err := io.ReadAll(tarReader)
			if err != nil {
				return OpenResult{}, err
			}
			result.Manifest, err = decodeManifest(manifestBytes, hdr.BrowserID)
			if err != nil {
				return OpenResult{}, err
			}
			manifestSeen = true
			continue
		}
		mode := os.FileMode(header.Mode) & 0o777
		if name == "profile" || strings.HasPrefix(name, "profile/") {
			if header.Typeflag == tar.TypeDir {
				if name == "profile" {
					profileRootMode = mode
					continue
				}
				rel := strings.TrimPrefix(name, "profile/")
				if err := root.MkdirAll(rel, 0o700); err != nil {
					return OpenResult{}, err
				}
				directoryModes[rel] = mode
				continue
			}
			if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
				return OpenResult{}, errors.New("unsupported profile archive entry")
			}
			rel := strings.TrimPrefix(name, "profile/")
			if err := root.MkdirAll(path.Dir(rel), 0o700); err != nil {
				return OpenResult{}, err
			}
			fileMode := archiveFileMode(mode, runtime.GOOS)
			file, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
			if err != nil {
				return OpenResult{}, err
			}
			_, copyErr := io.CopyN(file, tarReader, header.Size)
			chmodErr := root.Chmod(rel, fileMode)
			closeErr := file.Close()
			if copyErr != nil {
				return OpenResult{}, copyErr
			}
			if chmodErr != nil {
				return OpenResult{}, chmodErr
			}
			if closeErr != nil {
				return OpenResult{}, closeErr
			}
			continue
		}
		if strings.HasPrefix(name, "session/") && (header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA) {
			if _, err := rootPathSessionName(name); err != nil {
				return OpenResult{}, err
			}
			session, err := io.ReadAll(tarReader)
			if err != nil {
				return OpenResult{}, err
			}
			result.SessionFiles[strings.TrimPrefix(name, "session/")] = session
			continue
		}
		return OpenResult{}, errors.New("unsupported archive entry")
	}
	if !manifestSeen {
		return OpenResult{}, errors.New("capsule archive is missing its manifest")
	}
	var trailing [1]byte
	if count, err := io.ReadFull(zstdReader, trailing[:]); count != 0 || err != io.EOF {
		return OpenResult{}, errors.New("data follows the tar archive")
	}
	if err := chunks.finish(); err != nil {
		return OpenResult{}, err
	}
	directoryNames := make([]string, 0, len(directoryModes))
	for name := range directoryModes {
		directoryNames = append(directoryNames, name)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(directoryNames)))
	for _, name := range directoryNames {
		if err := root.Chmod(name, directoryModes[name]); err != nil {
			return OpenResult{}, err
		}
	}
	if err := os.Chmod(stagingDir, profileRootMode); err != nil {
		return OpenResult{}, err
	}
	if err := osutil.AtomicReplaceDir(stagingDir, dstProfileDir); err != nil {
		return OpenResult{}, err
	}
	return result, nil
}

func archiveFileMode(mode os.FileMode, goos string) os.FileMode {
	if goos == "windows" {
		return mode | 0o200
	}
	return mode
}

func rootPathSessionName(name string) (string, error) {
	local := strings.TrimPrefix(name, "session/")
	if !isLocalArchivePath(local) {
		return "", errors.New("invalid session archive path")
	}
	return local, nil
}

func isLocalArchivePath(name string) bool {
	if name == "" || path.IsAbs(name) || strings.ContainsAny(name, `\:`) {
		return false
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == "." || part == ".." || part == "" && i != len(parts)-1 {
			return false
		}
	}
	return true
}
