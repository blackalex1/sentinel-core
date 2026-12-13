package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var validECHServerNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// ECHKeyPair represents an RFC 9460 Encrypted Client Hello keypair formatted for Xray, Sing-box, or Hysteria 2.
type ECHKeyPair struct {
	ServerName    string `json:"serverName"`
	Format        string `json:"format"`
	ECHConfigList string `json:"echConfigList"`
	ECHServerKeys string `json:"echServerKeys"`
	ECHKeyPath    string `json:"echKeyPath,omitempty"`
}

type echCipherSuite struct {
	kdfID  uint16
	aeadID uint16
}

var (
	xrayECHSuites = []echCipherSuite{
		{0x0001, 0x0001}, {0x0001, 0x0002}, {0x0001, 0x0003},
		{0x0002, 0x0001}, {0x0002, 0x0002}, {0x0002, 0x0003},
		{0x0003, 0x0001}, {0x0003, 0x0002}, {0x0003, 0x0003},
	}
	singboxECHSuites = []echCipherSuite{
		{0x0001, 0x0001}, {0x0001, 0x0002}, {0x0001, 0x0003},
	}
	hysteriaECHSuites = []echCipherSuite{
		{0x0001, 0x0001},
	}
)

// ValidateECHServerName checks that a public ECH server name (SNI) is non-empty and safe.
func ValidateECHServerName(serverName string) error {
	clean := strings.TrimSpace(serverName)
	if clean == "" {
		return fmt.Errorf("SNI (serverName) is required to generate ECH keys")
	}
	if len(clean) > 253 || !validECHServerNameRe.MatchString(clean) {
		return fmt.Errorf("invalid SNI (serverName) for ECH: %q", clean)
	}
	return nil
}

func marshalSingleECHConfig(configID uint8, pubKey []byte, serverName string, suites []echCipherSuite) []byte {
	var contents bytes.Buffer
	contents.WriteByte(configID)
	_ = binary.Write(&contents, binary.BigEndian, uint16(0x0020)) // DHKEM(X25519, HKDF-SHA256)
	_ = binary.Write(&contents, binary.BigEndian, uint16(len(pubKey)))
	contents.Write(pubKey)

	_ = binary.Write(&contents, binary.BigEndian, uint16(len(suites)*4))
	for _, s := range suites {
		_ = binary.Write(&contents, binary.BigEndian, s.kdfID)
		_ = binary.Write(&contents, binary.BigEndian, s.aeadID)
	}

	contents.WriteByte(0x00) // maximum_name_length
	contents.WriteByte(byte(len(serverName)))
	contents.WriteString(serverName)
	_ = binary.Write(&contents, binary.BigEndian, uint16(0)) // empty extensions

	var cfg bytes.Buffer
	_ = binary.Write(&cfg, binary.BigEndian, uint16(0xfe0d)) // RFC 9460 draft-13 / TLS ECH version
	_ = binary.Write(&cfg, binary.BigEndian, uint16(contents.Len()))
	cfg.Write(contents.Bytes())
	return cfg.Bytes()
}

// GenerateECHKeyPair generates an X25519 HPKE keypair and RFC 9460 ECHConfigList / ECHKeys payload.
// Supported formats: "xray", "singbox", "hysteria". If outputPath is non-empty, writes ECH PEM to disk.
func GenerateECHKeyPair(serverName, format, outputPath string) (*ECHKeyPair, error) {
	cleanName := strings.TrimSpace(serverName)
	if err := ValidateECHServerName(cleanName); err != nil {
		return nil, err
	}

	normFmt := strings.ToLower(strings.TrimSpace(format))
	suites := xrayECHSuites
	switch normFmt {
	case "", "xray", "xray-core":
		normFmt = "xray"
		suites = xrayECHSuites
	case "singbox", "sing-box":
		normFmt = "singbox"
		suites = singboxECHSuites
	case "hysteria", "hysteria2":
		normFmt = "hysteria"
		suites = hysteriaECHSuites
	default:
		return nil, fmt.Errorf("unsupported ECH format: %s", format)
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ECH X25519 key: %w", err)
	}
	var configID [1]byte
	if normFmt == "hysteria" {
		if _, err := rand.Read(configID[:]); err != nil {
			return nil, fmt.Errorf("failed to generate ECH config ID: %w", err)
		}
	}

	echConfig := marshalSingleECHConfig(configID[0], priv.PublicKey().Bytes(), cleanName, suites)

	var listBuf bytes.Buffer
	_ = binary.Write(&listBuf, binary.BigEndian, uint16(len(echConfig)))
	listBuf.Write(echConfig)
	echConfigListBytes := listBuf.Bytes()

	privBytes := priv.Bytes()
	var keysBuf bytes.Buffer
	_ = binary.Write(&keysBuf, binary.BigEndian, uint16(len(privBytes)))
	keysBuf.Write(privBytes)
	_ = binary.Write(&keysBuf, binary.BigEndian, uint16(len(echConfig)))
	keysBuf.Write(echConfig)
	echKeyBlob := keysBuf.Bytes()

	res := &ECHKeyPair{
		ServerName: cleanName,
		Format:     normFmt,
	}

	switch normFmt {
	case "xray":
		res.ECHConfigList = base64.StdEncoding.EncodeToString(echConfigListBytes)
		res.ECHServerKeys = base64.StdEncoding.EncodeToString(echKeyBlob)
	case "singbox":
		cfgPEM := pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: echConfigListBytes})
		keysPEM := pem.EncodeToMemory(&pem.Block{Type: "ECH KEYS", Bytes: echKeyBlob})
		res.ECHConfigList = strings.TrimSpace(string(cfgPEM))
		res.ECHServerKeys = strings.TrimSpace(string(keysPEM))
	case "hysteria":
		res.ECHConfigList = base64.StdEncoding.EncodeToString(echConfigListBytes)
		var pemOut bytes.Buffer
		_ = pem.Encode(&pemOut, &pem.Block{Type: "ECH KEYS", Bytes: echKeyBlob})
		_ = pem.Encode(&pemOut, &pem.Block{Type: "ECH CONFIGS", Bytes: echConfigListBytes})
		res.ECHServerKeys = strings.TrimSpace(pemOut.String())
	}

	outPath := strings.TrimSpace(outputPath)
	if outPath != "" {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return nil, fmt.Errorf("failed to create ECH output directory: %w", err)
		}
		fileData := res.ECHServerKeys + "\n"
		if normFmt == "singbox" {
			fileData = res.ECHConfigList + "\n" + res.ECHServerKeys + "\n"
		}
		if err := os.WriteFile(outPath, []byte(fileData), 0o600); err != nil {
			return nil, fmt.Errorf("failed to write ECH key file: %w", err)
		}
		res.ECHKeyPath = outPath
	}

	return res, nil
}
