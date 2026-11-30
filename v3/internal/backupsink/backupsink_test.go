package backupsink

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
)

func TestLocalSinkPutGetAndPrune(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	sink := NewLocalSink(root)
	for seq, content := range map[uint64]string{1: "bundle-one", 2: "bundle-two", 3: "bundle-three"} {
		source := writeBundle(t, content)
		if err := sink.Put(ctx, "browser-a", seq, source, digest([]byte(content))); err != nil {
			t.Fatal(err)
		}
	}
	var downloaded bytes.Buffer
	if err := sink.Get(ctx, "browser-a", 2, &downloaded); err != nil {
		t.Fatal(err)
	}
	if downloaded.String() != "bundle-two" {
		t.Fatalf("downloaded bundle = %q", downloaded.String())
	}
	if err := sink.Prune(ctx, "browser-a", 2); err != nil {
		t.Fatal(err)
	}
	if err := sink.Get(ctx, "browser-a", 1, io.Discard); err == nil {
		t.Fatal("prune retained the oldest bundle")
	}
	for _, seq := range []uint64{2, 3} {
		if err := sink.Get(ctx, "browser-a", seq, io.Discard); err != nil {
			t.Fatalf("kept sequence %d is unreadable: %v", seq, err)
		}
	}
}

func TestLocalSinkListSeqs(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	sink := NewLocalSink(root)
	seqs, err := sink.ListSeqs(ctx, "missing")
	if err != nil || len(seqs) != 0 {
		t.Fatalf("missing scope sequences = %v, error = %v", seqs, err)
	}
	for _, seq := range []uint64{5, 1, 2} {
		source := writeBundle(t, "bundle")
		if err := sink.Put(ctx, "browser-a", seq, source, digest([]byte("bundle"))); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(root, "browser-a")
	if err := os.WriteFile(filepath.Join(dir, "seq-00000000000000000003.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "seq-0000000000000000000x.bpbundle"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	seqs, err = sink.ListSeqs(ctx, "browser-a")
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint64{1, 2, 5}; !reflect.DeepEqual(seqs, want) {
		t.Fatalf("local sequences = %v, want %v", seqs, want)
	}
}

func TestLocalSinkListScopes(t *testing.T) {
	root := filepath.Join(t.TempDir(), "vault")
	sink := NewLocalSink(root)
	scopes, err := sink.ListScopes(context.Background())
	if err != nil || len(scopes) != 0 {
		t.Fatalf("missing local vault scopes = %v, %v", scopes, err)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"zeta", ".hidden", "alpha"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "plain-file"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	scopes, err = sink.ListScopes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"alpha", "zeta"}; !reflect.DeepEqual(scopes, want) {
		t.Fatalf("local scopes = %v, want %v", scopes, want)
	}
}

func TestS3SinkPutGetPruneAndSigV4(t *testing.T) {
	const accessKey, secretKey = "test-access", "test-secret"
	objects := make(map[string][]byte)
	var mu sync.Mutex
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		if err := verifySigV4(r, body, accessKey, secretKey); err != nil {
			t.Errorf("invalid SigV4 request: %v", err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/test-bucket/")
		if r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			prefix := r.URL.Query().Get("prefix")
			mu.Lock()
			keys := make([]string, 0, len(objects))
			for storedKey := range objects {
				if strings.HasPrefix(storedKey, prefix) {
					keys = append(keys, storedKey)
				}
			}
			mu.Unlock()
			sort.Strings(keys)
			type listResponse struct {
				XMLName        xml.Name `xml:"ListBucketResult"`
				Truncated      bool     `xml:"IsTruncated"`
				CommonPrefixes []struct {
					Prefix string `xml:"Prefix"`
				} `xml:"CommonPrefixes"`
				Contents []struct {
					Key string `xml:"Key"`
				} `xml:"Contents"`
			}
			response := listResponse{}
			if r.URL.Query().Get("delimiter") == "/" {
				seen := make(map[string]struct{})
				for _, listedKey := range keys {
					remainder := strings.TrimPrefix(listedKey, prefix)
					separator := strings.IndexByte(remainder, '/')
					if separator < 0 {
						continue
					}
					commonPrefix := prefix + remainder[:separator+1]
					seen[commonPrefix] = struct{}{}
				}
				for commonPrefix := range seen {
					response.CommonPrefixes = append(response.CommonPrefixes, struct {
						Prefix string `xml:"Prefix"`
					}{Prefix: commonPrefix})
				}
				w.Header().Set("Content-Type", "application/xml")
				if err := xml.NewEncoder(w).Encode(response); err != nil {
					t.Errorf("encode common prefix response: %v", err)
				}
				return
			}
			for _, listedKey := range keys {
				response.Contents = append(response.Contents, struct {
					Key string `xml:"Key"`
				}{Key: listedKey})
			}
			w.Header().Set("Content-Type", "application/xml")
			if err := xml.NewEncoder(w).Encode(response); err != nil {
				t.Errorf("encode list response: %v", err)
			}
			return
		}
		if r.Method == http.MethodPut {
			if r.ContentLength != int64(len(body)) {
				t.Errorf("Content-Length = %d, body bytes = %d", r.ContentLength, len(body))
			}
			mu.Lock()
			objects[key] = append([]byte(nil), body...)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodGet {
			mu.Lock()
			stored, exists := objects[key]
			mu.Unlock()
			if !exists {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(stored)
			return
		}
		if r.Method == http.MethodDelete {
			mu.Lock()
			delete(objects, key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "unsupported", http.StatusMethodNotAllowed)
	})
	sink, err := NewS3Sink(S3Config{
		Endpoint: "http://s3.example.test", Bucket: "test-bucket", Region: "us-east-1", AccessKey: accessKey,
		SecretKey: secretKey, Prefix: "browser-backups", Client: &http.Client{Transport: handlerTransport{handler: handler}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	seqs, err := sink.ListSeqs(ctx, "browser-a")
	if err != nil || len(seqs) != 0 {
		t.Fatalf("empty S3 scope sequences = %v, error = %v", seqs, err)
	}
	for seq, content := range map[uint64]string{1: "bundle-one", 2: "bundle-two", 3: "bundle-three"} {
		source := writeBundle(t, content)
		if err := sink.Put(ctx, "browser-a", seq, source, digest([]byte(content))); err != nil {
			t.Fatal(err)
		}
	}
	seqs, err = sink.ListSeqs(ctx, "browser-a")
	if err != nil {
		t.Fatal(err)
	}
	if want := []uint64{1, 2, 3}; !reflect.DeepEqual(seqs, want) {
		t.Fatalf("S3 sequences = %v, want %v", seqs, want)
	}
	scopes, err := sink.ListScopes(ctx)
	if err != nil || !reflect.DeepEqual(scopes, []string{"browser-a"}) {
		t.Fatalf("prefixed S3 scopes = %v, %v", scopes, err)
	}
	unprefixedSink, err := NewS3Sink(S3Config{
		Endpoint: "http://s3.example.test", Bucket: "test-bucket", Region: "us-east-1", AccessKey: accessKey,
		SecretKey: secretKey, Client: &http.Client{Transport: handlerTransport{handler: handler}},
	})
	if err != nil {
		t.Fatal(err)
	}
	scopes, err = unprefixedSink.ListScopes(ctx)
	if err != nil || !reflect.DeepEqual(scopes, []string{"browser-backups"}) {
		t.Fatalf("unprefixed S3 scopes = %v, %v", scopes, err)
	}
	var downloaded bytes.Buffer
	if err := sink.Get(ctx, "browser-a", 2, &downloaded); err != nil {
		t.Fatal(err)
	}
	if downloaded.String() != "bundle-two" {
		t.Fatalf("downloaded S3 bundle = %q", downloaded.String())
	}
	if err := sink.Prune(ctx, "browser-a", 2); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(objects) != 2 {
		t.Fatalf("S3 object count after prune = %d", len(objects))
	}
	if _, exists := objects["browser-backups/browser-a/seq-00000000000000000001.bpbundle"]; exists {
		t.Fatal("S3 prune retained the oldest bundle")
	}
}

func TestS3SessionTokenSigV4(t *testing.T) {
	const accessKey, secretKey = "test-access", "test-secret"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := verifySigV4(r, nil, accessKey, secretKey); err != nil {
			t.Errorf("invalid SigV4 request: %v", err)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	sink, err := NewS3Sink(S3Config{
		Endpoint: "http://s3.example.test", Bucket: "test-bucket", Region: "us-east-1", AccessKey: accessKey,
		SecretKey: secretKey, SessionToken: "test-session-token", Client: &http.Client{Transport: handlerTransport{handler: handler}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Get(context.Background(), "browser-a", 1, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestSigV4GoldenVector(t *testing.T) {
	const date = "20130524T000000Z"
	const authorization = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20130524/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=dd9bb5d179f0ee58d628f658d4faf22dbe42a060760808f23481cd9ee6a82d30"
	sink, err := NewS3Sink(S3Config{
		Endpoint: "https://example.r2.cloudflarestorage.com", Bucket: "test-bucket", Region: "auto",
		AccessKey: "AKIDEXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet,
		"https://example.r2.cloudflarestorage.com/test-bucket/object?continuation-token=part%2F~&list-type=2", nil)
	if err != nil {
		t.Fatal(err)
	}
	gotAuthorization := sink.sign(req, emptySHA256, date)
	canonicalRequest, _ := sink.canonicalRequest(req)
	wantCanonicalRequest := "GET\n/test-bucket/object\ncontinuation-token=part%2F~&list-type=2\n" +
		"host:example.r2.cloudflarestorage.com\n" +
		"x-amz-content-sha256:" + emptySHA256 + "\n" +
		"x-amz-date:" + date + "\n\n" +
		"host;x-amz-content-sha256;x-amz-date\n" + emptySHA256
	if canonicalRequest != wantCanonicalRequest {
		t.Fatalf("CanonicalRequest = %q, want %q", canonicalRequest, wantCanonicalRequest)
	}
	if !strings.Contains(canonicalRequest, "x-amz-date:"+date+"\n\nhost;") {
		t.Fatalf("CanonicalRequest is missing the standard blank line: %q", canonicalRequest)
	}
	if gotAuthorization != authorization {
		t.Fatalf("Authorization = %q, want %q", gotAuthorization, authorization)
	}
}

type handlerTransport struct {
	handler http.Handler
}

func (transport handlerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body == nil {
		request.Body = http.NoBody
	}
	recorder := httptest.NewRecorder()
	transport.handler.ServeHTTP(recorder, request)
	return recorder.Result(), nil
}

func TestS3VirtualHostedAddressing(t *testing.T) {
	sink, err := NewS3Sink(S3Config{
		Endpoint: "https://storage.example.test", Bucket: "test-bucket", AccessKey: "access", SecretKey: "secret", VirtualHosted: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	objectURL := sink.objectURL("browser-a/seq-00000000000000000001.bpbundle", nil)
	if objectURL.Host != "test-bucket.storage.example.test" || objectURL.Path != "/browser-a/seq-00000000000000000001.bpbundle" {
		t.Fatalf("virtual hosted URL = %s", objectURL)
	}
}

func verifySigV4(r *http.Request, body []byte, accessKey, secretKey string) error {
	if r.Header.Get("X-Amz-Content-Sha256") == "" || r.Header.Get("X-Amz-Date") == "" {
		return fmt.Errorf("missing X-Amz signing headers")
	}
	if r.Method == http.MethodPut && r.Header.Get("X-Amz-Content-Sha256") != digest(body) {
		return fmt.Errorf("X-Amz-Content-Sha256 does not match body")
	}
	if r.Method != http.MethodPut && r.Header.Get("X-Amz-Content-Sha256") != emptySHA256 {
		return fmt.Errorf("empty request has the wrong payload hash")
	}
	authorization := strings.TrimPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ")
	fields := strings.Split(authorization, ", ")
	if len(fields) != 3 {
		return fmt.Errorf("malformed Authorization header")
	}
	credential := strings.TrimPrefix(fields[0], "Credential=")
	parts := strings.Split(credential, "/")
	if len(parts) != 5 || parts[0] != accessKey || parts[2] != "us-east-1" || parts[3] != "s3" || parts[4] != "aws4_request" {
		return fmt.Errorf("unexpected credential scope %q", credential)
	}
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := "host:" + strings.ToLower(r.Host) + "\n" +
		"x-amz-content-sha256:" + r.Header.Get("X-Amz-Content-Sha256") + "\n" +
		"x-amz-date:" + r.Header.Get("X-Amz-Date") + "\n"
	if token := r.Header.Get("X-Amz-Security-Token"); token != "" {
		canonicalHeaders += "x-amz-security-token:" + token + "\n"
		signedHeaders += ";x-amz-security-token"
	}
	if strings.TrimPrefix(fields[1], "SignedHeaders=") != signedHeaders {
		return fmt.Errorf("unexpected signed headers %q", fields[1])
	}
	date := r.Header.Get("X-Amz-Date")
	query := canonicalQuery(r.URL.Query())
	canonicalRequest := strings.Join([]string{r.Method, r.URL.EscapedPath(), query, canonicalHeaders,
		signedHeaders, r.Header.Get("X-Amz-Content-Sha256")}, "\n")
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	scope := strings.Join(parts[1:], "/")
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])
	dateKey := testHMAC([]byte("AWS4"+secretKey), parts[1])
	regionKey := testHMAC(dateKey, parts[2])
	serviceKey := testHMAC(regionKey, parts[3])
	signingKey := testHMAC(serviceKey, parts[4])
	want := hex.EncodeToString(testHMAC(signingKey, toSign))
	if strings.TrimPrefix(fields[2], "Signature=") != want {
		return fmt.Errorf("signature mismatch")
	}
	return nil
}

func testHMAC(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(value))
	return mac.Sum(nil)
}

func digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func writeBundle(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "source.bpbundle")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
