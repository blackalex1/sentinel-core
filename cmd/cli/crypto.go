package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

func handleEncrypt() {
	fs := flag.NewFlagSet("encrypt", flag.ExitOnError)
	secret := fs.String("secret", "", "Master secret key")
	text := fs.String("text", "", "Plaintext to encrypt")
	data := fs.String("data", "", "Data alias")
	_ = fs.Parse(os.Args[2:])

	val := *text
	if val == "" {
		val = *data
	}

	if *secret == "" || val == "" {
		fmt.Println("Error: --secret and --text/--data are required")
		exitFunc(1)
		return
	}

	vault, err := crypto.NewVault(*secret)
	if err != nil {
		fmt.Printf("Vault error: %v\n", err)
		exitFunc(1)
		return
	}

	enc, err := vault.EncryptString(val)
	if err != nil {
		fmt.Printf("Encrypt error: %v\n", err)
		exitFunc(1)
		return
	}

	res, _ := json.Marshal(map[string]string{"payload": enc})
	fmt.Println(string(res))
}

func handleDecrypt() {
	fs := flag.NewFlagSet("decrypt", flag.ExitOnError)
	secret := fs.String("secret", "", "Master secret key")
	payload := fs.String("payload", "", "Ciphertext to decrypt")
	_ = fs.Parse(os.Args[2:])

	if *secret == "" || *payload == "" {
		fmt.Println("Error: --secret and --payload are required")
		exitFunc(1)
		return
	}

	vault, err := crypto.NewVault(*secret)
	if err != nil {
		fmt.Printf("Vault error: %v\n", err)
		exitFunc(1)
		return
	}

	dec, err := vault.DecryptString(*payload)
	if err != nil {
		fmt.Printf("Decrypt error: %v\n", err)
		exitFunc(1)
		return
	}

	res, _ := json.Marshal(map[string]string{"plaintext": dec})
	fmt.Println(string(res))
}

func handleKeypair() {
	kp, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		fmt.Printf("Key error: %v\n", err)
		exitFunc(1)
		return
	}
	bytes, _ := json.MarshalIndent(kp, "", "  ")
	fmt.Println(string(bytes))
}

func handleVlessEnc() {
	keys, err := crypto.GenerateVlessEncKeys()
	if err != nil {
		fmt.Printf("Key generation error: %v\n", err)
		exitFunc(1)
		return
	}
	res := map[string]any{
		"success":  true,
		"x25519":   keys.X25519,
		"mlkem768": keys.MLKEM768,
	}
	data, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(data))
}

func handleWireGuardKeypair() {
	kp, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		fmt.Printf("Key error: %v\n", err)
		exitFunc(1)
		return
	}
	res := map[string]any{
		"success":      true,
		"privateKey":   kp.PrivateKey,
		"publicKey":    kp.PublicKey,
		"preSharedKey": kp.PreSharedKey,
	}
	bytes, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(bytes))
}

func handleShadowsocksKey() {
	fs := flag.NewFlagSet("ss-key", flag.ExitOnError)
	method := fs.String("method", "", "Shadowsocks cipher method")
	_ = fs.Parse(os.Args[2:])

	key, err := crypto.GenerateShadowsocksKey(*method)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	out, _ := json.Marshal(map[string]any{"success": true, "password": key})
	fmt.Println(string(out))
}

func handleMLDSA65Keypair() {
	kp, err := crypto.GenerateMLDSA65KeyPair()
	if err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	out, _ := json.MarshalIndent(map[string]any{
		"success": true,
		"seed":    kp.Seed,
		"verify":  kp.Verify,
	}, "", "  ")
	fmt.Println(string(out))
}

func handleECHKeypair() {
	fs := flag.NewFlagSet("ech-keypair", flag.ExitOnError)
	serverName := fs.String("server-name", "", "Public ECH serverName (SNI)")
	format := fs.String("format", "xray", "Output format (xray|singbox|hysteria)")
	outFile := fs.String("out", "", "Optional PEM file output path")
	_ = fs.Parse(os.Args[2:])

	kp, err := crypto.GenerateECHKeyPair(*serverName, *format, *outFile)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	out, _ := json.MarshalIndent(map[string]any{
		"success":       true,
		"serverName":    kp.ServerName,
		"format":        kp.Format,
		"echConfigList": kp.ECHConfigList,
		"echServerKeys": kp.ECHServerKeys,
		"echKeyPath":    kp.ECHKeyPath,
	}, "", "  ")
	fmt.Println(string(out))
}

func handleCertEnsure() {
	fs := flag.NewFlagSet("cert-ensure", flag.ExitOnError)
	reqJSON := fs.String("json", "", "CertRequest JSON")
	_ = fs.Parse(os.Args[2:])

	raw := []byte(*reqJSON)
	if len(raw) == 0 {
		raw, _ = io.ReadAll(os.Stdin)
	}
	var req crypto.CertRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	st, err := crypto.EnsureSelfSignedCert(req)
	if err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	out, _ := json.MarshalIndent(st, "", "  ")
	fmt.Println(string(out))
}

func handleCertStatus() {
	fs := flag.NewFlagSet("cert-status", flag.ExitOnError)
	reqJSON := fs.String("json", "", "CertRequest JSON")
	_ = fs.Parse(os.Args[2:])

	raw := []byte(*reqJSON)
	if len(raw) == 0 {
		raw, _ = io.ReadAll(os.Stdin)
	}
	var req crypto.CertRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	st := crypto.InspectCertStatus(req)
	out, _ := json.MarshalIndent(st, "", "  ")
	fmt.Println(string(out))
}

func handleWarpRegister() {
	acc, err := crypto.RegisterWARPAccount()
	if err != nil {
		out, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		fmt.Println(string(out))
		exitFunc(1)
		return
	}
	out, _ := json.MarshalIndent(map[string]any{
		"success":         true,
		"private_key":     acc.PrivateKey,
		"public_key":      acc.PublicKey,
		"address_v4":      acc.AddressV4,
		"address_v6":      acc.AddressV6,
		"peer_public_key": acc.PeerPublicKey,
		"endpoint":        acc.Endpoint,
		"reserved":        acc.Reserved,
	}, "", "  ")
	fmt.Println(string(out))
}

func handleCertMatches() {
	fs := flag.NewFlagSet("cert-matches", flag.ExitOnError)
	certPath := fs.String("cert", "", "Path to certificate PEM")
	domain := fs.String("domain", "", "Hostname or IP to verify")
	_ = fs.Parse(os.Args[2:])

	matches := crypto.CertMatchesDomain(*certPath, *domain)
	out, _ := json.Marshal(map[string]any{"matches": matches})
	fmt.Println(string(out))
}
