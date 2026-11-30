package backupsink

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

type S3Config struct {
	Endpoint      string
	Bucket        string
	Region        string
	AccessKey     string
	SecretKey     string
	SessionToken  string
	Prefix        string
	VirtualHosted bool
	Client        *http.Client
}

type S3Sink struct {
	endpoint      *url.URL
	bucket        string
	region        string
	accessKey     string
	secretKey     string
	sessionToken  string
	prefix        string
	virtualHosted bool
	client        *http.Client
}

func NewS3Sink(config S3Config) (*S3Sink, error) {
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("invalid S3 endpoint")
	}
	if config.Bucket == "" || config.AccessKey == "" || config.SecretKey == "" {
		return nil, errors.New("S3 bucket and credentials are required")
	}
	if config.Region == "" {
		config.Region = "us-east-1"
	}
	if config.Client == nil {
		config.Client = http.DefaultClient
	}
	return &S3Sink{
		endpoint: endpoint, bucket: config.Bucket, region: config.Region, accessKey: config.AccessKey,
		secretKey: config.SecretKey, sessionToken: config.SessionToken, prefix: strings.Trim(config.Prefix, "/"),
		virtualHosted: config.VirtualHosted, client: config.Client,
	}, nil
}

func (s *S3Sink) Put(ctx context.Context, browserID string, stateSeq uint64, srcPath, sha256Hex string) error {
	if _, err := hex.DecodeString(sha256Hex); err != nil || len(sha256Hex) != 64 {
		return errors.New("invalid SHA-256 digest")
	}
	file, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	key, err := s.objectKey(browserID, stateSeq)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.objectURL(key, nil).String(), file)
	if err != nil {
		return err
	}
	req.ContentLength = info.Size()
	resp, err := s.send(req, strings.ToLower(sha256Hex))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return checkResponse(resp)
}

func (s *S3Sink) Get(ctx context.Context, browserID string, stateSeq uint64, dst io.Writer) error {
	key, err := s.objectKey(browserID, stateSeq)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL(key, nil).String(), nil)
	if err != nil {
		return err
	}
	resp, err := s.send(req, emptySHA256)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := checkResponse(resp); err != nil {
		return err
	}
	_, err = io.Copy(dst, resp.Body)
	return err
}

func (s *S3Sink) ListSeqs(ctx context.Context, scopeID string) ([]uint64, error) {
	if _, err := s.objectKey(scopeID, 0); err != nil {
		return nil, err
	}
	listPrefix := s.prefixKey(scopeID)
	query := make(url.Values)
	query.Set("list-type", "2")
	query.Set("prefix", listPrefix)
	var seqs []uint64
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL("", query).String(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := s.send(req, emptySHA256)
		if err != nil {
			return nil, err
		}
		var page struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
		}
		if err := checkResponse(resp); err != nil {
			resp.Body.Close()
			return nil, err
		}
		decodeErr := xml.NewDecoder(resp.Body).Decode(&page)
		closeErr := resp.Body.Close()
		if decodeErr != nil {
			return nil, decodeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		for _, object := range page.Contents {
			name := strings.TrimPrefix(object.Key, listPrefix)
			if name == object.Key {
				continue
			}
			if seq, ok := parseSeqName(name); ok {
				seqs = append(seqs, seq)
			}
		}
		if !page.IsTruncated {
			break
		}
		if page.NextContinuationToken == "" {
			return nil, errors.New("truncated S3 listing has no continuation token")
		}
		query.Set("continuation-token", page.NextContinuationToken)
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	if seqs == nil {
		seqs = []uint64{}
	}
	return seqs, nil
}

func (s *S3Sink) ListScopes(ctx context.Context) ([]string, error) {
	query := make(url.Values)
	query.Set("list-type", "2")
	query.Set("delimiter", "/")
	listPrefix := ""
	if s.prefix != "" {
		listPrefix = s.prefix + "/"
		query.Set("prefix", listPrefix)
	}
	scopesByName := make(map[string]struct{})
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL("", query).String(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := s.send(req, emptySHA256)
		if err != nil {
			return nil, err
		}
		var page struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			CommonPrefixes        []struct {
				Prefix string `xml:"Prefix"`
			} `xml:"CommonPrefixes"`
		}
		if err := checkResponse(resp); err != nil {
			resp.Body.Close()
			return nil, err
		}
		decodeErr := xml.NewDecoder(resp.Body).Decode(&page)
		closeErr := resp.Body.Close()
		if decodeErr != nil {
			return nil, decodeErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		for _, common := range page.CommonPrefixes {
			if listPrefix != "" && !strings.HasPrefix(common.Prefix, listPrefix) {
				continue
			}
			name := strings.TrimSuffix(strings.TrimPrefix(common.Prefix, listPrefix), "/")
			if name != "" && !strings.Contains(name, "/") {
				scopesByName[name] = struct{}{}
			}
		}
		if !page.IsTruncated {
			break
		}
		if page.NextContinuationToken == "" {
			return nil, errors.New("truncated S3 listing has no continuation token")
		}
		query.Set("continuation-token", page.NextContinuationToken)
	}
	scopes := make([]string, 0, len(scopesByName))
	for name := range scopesByName {
		scopes = append(scopes, name)
	}
	sort.Strings(scopes)
	return scopes, nil
}

func (s *S3Sink) Prune(ctx context.Context, browserID string, keep int) error {
	if keep < 0 {
		return errors.New("keep must not be negative")
	}
	if _, err := s.objectKey(browserID, 0); err != nil {
		return err
	}
	listPrefix := s.prefixKey(browserID) + "seq-"
	query := make(url.Values)
	query.Set("list-type", "2")
	query.Set("prefix", listPrefix)
	var keys []string
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL("", query).String(), nil)
		if err != nil {
			return err
		}
		resp, err := s.send(req, emptySHA256)
		if err != nil {
			return err
		}
		var page struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
		}
		if err := checkResponse(resp); err != nil {
			resp.Body.Close()
			return err
		}
		decodeErr := xml.NewDecoder(resp.Body).Decode(&page)
		closeErr := resp.Body.Close()
		if decodeErr != nil {
			return decodeErr
		}
		if closeErr != nil {
			return closeErr
		}
		for _, object := range page.Contents {
			keys = append(keys, object.Key)
		}
		if !page.IsTruncated {
			break
		}
		query.Set("continuation-token", page.NextContinuationToken)
	}
	sort.Strings(keys)
	remove := len(keys) - keep
	if remove < 0 {
		remove = 0
	}
	for _, key := range keys[:remove] {
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.objectURL(key, nil).String(), nil)
		if err != nil {
			return err
		}
		resp, err := s.send(req, emptySHA256)
		if err != nil {
			return err
		}
		err = checkResponse(resp)
		resp.Body.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *S3Sink) send(req *http.Request, payloadHash string) (*http.Response, error) {
	date := time.Now().UTC().Format("20060102T150405Z")
	req.Header.Set("Authorization", s.sign(req, payloadHash, date))
	return s.client.Do(req)
}

func (s *S3Sink) sign(req *http.Request, payloadHash, date string) string {
	day := date[:8]
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Date", date)
	if s.sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.sessionToken)
	}
	canonicalRequest, signedHeaders := s.canonicalRequest(req)
	hash := sha256.Sum256([]byte(canonicalRequest))
	scope := day + "/" + s.region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(hash[:])
	dateKey := hmacSHA256([]byte("AWS4"+s.secretKey), day)
	regionKey := hmacSHA256(dateKey, s.region)
	serviceKey := hmacSHA256(regionKey, "s3")
	signingKey := hmacSHA256(serviceKey, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(signingKey, toSign))
	return "AWS4-HMAC-SHA256 Credential=" + s.accessKey + "/" + scope + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature
}

func (s *S3Sink) canonicalRequest(req *http.Request) (string, string) {
	canonicalHeaders := "host:" + strings.ToLower(req.URL.Host) + "\n" +
		"x-amz-content-sha256:" + req.Header.Get("X-Amz-Content-Sha256") + "\n" +
		"x-amz-date:" + req.Header.Get("X-Amz-Date") + "\n"
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	if token := req.Header.Get("X-Amz-Security-Token"); token != "" {
		canonicalHeaders += "x-amz-security-token:" + token + "\n"
		signedHeaders += ";x-amz-security-token"
	}
	canonicalRequest := strings.Join([]string{
		req.Method, req.URL.EscapedPath(), canonicalQuery(req.URL.Query()), canonicalHeaders,
		signedHeaders, req.Header.Get("X-Amz-Content-Sha256"),
	}, "\n")
	return canonicalRequest, signedHeaders
}

func (s *S3Sink) objectKey(browserID string, stateSeq uint64) (string, error) {
	if browserID == "" || browserID == "." || browserID == ".." || strings.ContainsAny(browserID, `/\`) {
		return "", errors.New("invalid browser ID")
	}
	return s.prefixKey(browserID) + objectName(stateSeq), nil
}

func (s *S3Sink) prefixKey(browserID string) string {
	if s.prefix == "" {
		return browserID + "/"
	}
	return s.prefix + "/" + browserID + "/"
}

func (s *S3Sink) objectURL(key string, query url.Values) *url.URL {
	endpoint := *s.endpoint
	basePath := strings.TrimRight(endpoint.Path, "/")
	endpoint.Path = basePath + "/" + s.bucket + "/" + key
	if s.virtualHosted {
		endpoint.Host = s.bucket + "." + endpoint.Host
		endpoint.Path = basePath + "/" + key
	}
	endpoint.RawPath = ""
	if query != nil {
		endpoint.RawQuery = query.Encode()
	}
	return &endpoint
}

func canonicalQuery(values url.Values) string {
	var pairs []string
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		items := append([]string(nil), values[key]...)
		sort.Strings(items)
		for _, value := range items {
			pairs = append(pairs, awsEscape(key)+"="+awsEscape(value))
		}
	}
	return strings.Join(pairs, "&")
}

func awsEscape(value string) string {
	escaped := strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
	return strings.ReplaceAll(escaped, "%7E", "~")
}

func hmacSHA256(key []byte, value string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	return mac.Sum(nil)
}

func checkResponse(resp *http.Response) error {
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("S3 request failed with %s: %s", resp.Status, strings.TrimSpace(string(body)))
}
