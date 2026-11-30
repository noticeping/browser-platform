package center

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"browser-platform/v3/internal/capsule"
	"golang.org/x/crypto/argon2"
)

type certificateAuthority struct {
	certificate    *x509.Certificate
	privateKey     ed25519.PrivateKey
	certificatePEM []byte
}

type storedCA struct {
	CertificatePEM []byte `json:"certificate_pem"`
	PrivateKey     []byte `json:"private_key"`
}

type storedVault struct {
	EncKeyID   string                  `json:"enc_key_id"`
	PublicKey  []byte                  `json:"public_key"`
	PrivateKey []byte                  `json:"private_key"`
	PassSlot   *capsule.PassphraseSlot `json:"pass_slot"`
}

func loadCA(path string, now time.Time) (*certificateAuthority, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, err
		}
		var stored storedCA
		if err := json.Unmarshal(data, &stored); err != nil {
			return nil, err
		}
		block, _ := pem.Decode(stored.CertificatePEM)
		if block == nil {
			return nil, errors.New("invalid center CA certificate")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if len(stored.PrivateKey) != ed25519.PrivateKeySize {
			return nil, errors.New("invalid center CA private key")
		}
		return &certificateAuthority{certificate: certificate, privateKey: ed25519.PrivateKey(stored.PrivateKey), certificatePEM: stored.CertificatePEM}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Browser Platform Center CA"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.AddDate(20, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		return nil, err
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	encoded, err := json.Marshal(storedCA{CertificatePEM: certificatePEM, PrivateKey: privateKey})
	if err != nil {
		return nil, err
	}
	if err := writePrivateFile(path, encoded); err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(certificateDER)
	if err != nil {
		return nil, err
	}
	return &certificateAuthority{certificate: certificate, privateKey: privateKey, certificatePEM: certificatePEM}, nil
}

func (ca *certificateAuthority) IssueNodeCert(nodeID string, now time.Time) ([]byte, []byte, string, error) {
	serialNumber, err := randomSerial()
	if err != nil {
		return nil, nil, "", err
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	certificateTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: nodeID},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, certificateTemplate, ca.certificate, publicKey, ca.privateKey)
	if err != nil {
		return nil, nil, "", err
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, nil, "", err
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	return certificatePEM, privateKeyPEM, serialNumber.Text(16), nil
}

func (ca *certificateAuthority) IssueServerCert(hosts []string, now time.Time) (tls.Certificate, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serialNumber, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	dnsNames := []string{"bp-center", "localhost"}
	ipAddresses := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, host := range hosts {
		if host == "" {
			continue
		}
		if address := net.ParseIP(host); address != nil {
			ipAddresses = append(ipAddresses, address)
			continue
		}
		dnsNames = append(dnsNames, host)
	}
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "bp-center"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddresses,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, ca.certificate, publicKey, ca.privateKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	return tls.X509KeyPair(certificatePEM, privateKeyPEM)
}

func loadVault(path, passphrase string) (capsule.VaultKeyPair, string, bool, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		if err := os.Chmod(path, 0o600); err != nil {
			return capsule.VaultKeyPair{}, "", false, err
		}
		var stored storedVault
		if err := json.Unmarshal(data, &stored); err != nil {
			return capsule.VaultKeyPair{}, "", false, err
		}
		if len(stored.PrivateKey) != 32 || len(stored.PublicKey) != 32 || stored.EncKeyID == "" {
			return capsule.VaultKeyPair{}, "", false, errors.New("invalid center vault key")
		}
		return capsule.VaultKeyPair{PublicKey: stored.PublicKey, PrivateKey: stored.PrivateKey, PassSlot: stored.PassSlot}, stored.EncKeyID, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return capsule.VaultKeyPair{}, "", false, err
	}
	if passphrase == "" {
		passphrase, err = randomToken(32)
		if err != nil {
			return capsule.VaultKeyPair{}, "", false, err
		}
	}
	encKeyID, err := randomToken(16)
	if err != nil {
		return capsule.VaultKeyPair{}, "", false, err
	}
	vault, err := capsule.GenerateVaultKey(encKeyID, passphrase)
	if err != nil {
		return capsule.VaultKeyPair{}, "", false, err
	}
	encoded, err := json.Marshal(storedVault{EncKeyID: encKeyID, PublicKey: vault.PublicKey, PrivateKey: vault.PrivateKey, PassSlot: vault.PassSlot})
	if err != nil {
		return capsule.VaultKeyPair{}, "", false, err
	}
	if err := writePrivateFile(path, encoded); err != nil {
		return capsule.VaultKeyPair{}, "", false, err
	}
	return vault, encKeyID, true, nil
}

func writePrivateFile(path string, contents []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(contents); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	return file.Close()
}

func randomSerial() (*big.Int, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		return nil, fmt.Errorf("failed to create certificate serial")
	}
	return serial, nil
}

func randomToken(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 2, 64*1024, 2, 32)
	return fmt.Sprintf("argon2id$v=19$m=65536,t=2,p=2$%s$%s", hex.EncodeToString(salt), hex.EncodeToString(hash)), nil
}

func checkPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "argon2id" || parts[1] != "v=19" || parts[2] != "m=65536,t=2,p=2" {
		return false
	}
	salt, err := hex.DecodeString(parts[3])
	if err != nil || len(salt) != 16 {
		return false
	}
	expected, err := hex.DecodeString(parts[4])
	if err != nil || len(expected) != 32 {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, 2, 64*1024, 2, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}
