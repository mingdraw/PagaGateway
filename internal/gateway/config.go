package gateway

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
)

const PlainTCPWarning = "WARNING: TLS is disabled. Traffic and tokens are sent in plaintext, and the server identity is not verified. Use only on trusted networks."

var (
	errRelayCertificateMissing  = errors.New("missing relay certificate")
	errRelayFingerprintMismatch = errors.New("relay certificate fingerprint mismatch")
)

type Route struct {
	ID          string `json:"id"`
	ClientToken string `json:"client_token"`
	AccessToken string `json:"access_token"`
	MaxTunnels  int    `json:"max_tunnels,omitempty"`
}

type ServerConfig struct {
	Listen         string  `json:"listen"`
	CertFile       string  `json:"cert_file,omitempty"`
	KeyFile        string  `json:"key_file,omitempty"`
	MaxConnections int     `json:"max_connections"`
	Routes         []Route `json:"routes"`
}

type ClientConfig struct {
	Server       string   `json:"server"`
	Fingerprint  string   `json:"server_fingerprint,omitempty"`
	ID           string   `json:"id"`
	Token        string   `json:"token"`
	Allow        []string `json:"allowed_targets"`
	AllowUDP     []string `json:"allowed_udp_targets,omitempty"`
	MaxTunnels   int      `json:"max_tunnels"`
	BuildVersion string   `json:"-"` // set by the running executable
}

func LoadConfig(path string, value any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return errors.New("invalid configuration JSON")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("configuration must contain one JSON object")
	}
	return nil
}

func validID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for _, ch := range id {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}

// Pinning is the trust model: a certificate hash must be distributed out of band.
// The TLS implementation still verifies possession of the certificate's key.
func PinnedTLS(fingerprint string) (*tls.Config, error) {
	fingerprint = strings.TrimPrefix(strings.TrimSpace(fingerprint), "SHA256:")
	fingerprint = strings.ReplaceAll(fingerprint, ":", "")
	pin, err := hex.DecodeString(fingerprint)
	if err != nil || len(pin) != sha256.Size {
		return nil, errors.New("server_fingerprint must be a SHA-256 certificate hex digest")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// PKI name/CA/expiry validation is replaced by exact certificate pinning.
		InsecureSkipVerify: true, //nolint:gosec // mandatory VerifyConnection below
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return errRelayCertificateMissing
			}
			digest := sha256.Sum256(s.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
				return errRelayFingerprintMismatch
			}
			return nil
		},
	}, nil
}
