package main

import (
	"encoding/json"
	"flag"
	"fmt"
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

	printJSON(map[string]string{"payload": enc})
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

	printJSON(map[string]string{"plaintext": dec})
}

func handleKeypair() {
	kp, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		fmt.Printf("Key error: %v\n", err)
		exitFunc(1)
		return
	}
	printJSONIndent(kp)
}

func handleVlessEnc() {
	keys, err := crypto.GenerateVlessEncKeys()
	if err != nil {
		fmt.Printf("Key generation error: %v\n", err)
		exitFunc(1)
		return
	}
	printJSONIndent(map[string]any{
		"success":  true,
		"x25519":   keys.X25519,
		"mlkem768": keys.MLKEM768,
	})
}

func handleWireGuardKeypair() {
	kp, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		fmt.Printf("Key error: %v\n", err)
		exitFunc(1)
		return
	}
	printJSONIndent(map[string]any{
		"success":      true,
		"privateKey":   kp.PrivateKey,
		"publicKey":    kp.PublicKey,
		"preSharedKey": kp.PreSharedKey,
	})
}

func handleShadowsocksKey() {
	fs := flag.NewFlagSet("ss-key", flag.ExitOnError)
	method := fs.String("method", "", "Shadowsocks cipher method")
	_ = fs.Parse(os.Args[2:])

	key, err := crypto.GenerateShadowsocksKey(*method)
	if err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSON(map[string]any{"success": true, "password": key})
}

func handleMLDSA65Keypair() {
	kp, err := crypto.GenerateMLDSA65KeyPair()
	if err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSONIndent(map[string]any{
		"success": true,
		"seed":    kp.Seed,
		"verify":  kp.Verify,
	})
}

func handleECHKeypair() {
	fs := flag.NewFlagSet("ech-keypair", flag.ExitOnError)
	serverName := fs.String("server-name", "", "Public ECH serverName (SNI)")
	format := fs.String("format", "xray", "Output format (xray|singbox|hysteria)")
	outFile := fs.String("out", "", "Optional PEM file output path")
	_ = fs.Parse(os.Args[2:])

	kp, err := crypto.GenerateECHKeyPair(*serverName, *format, *outFile)
	if err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSONIndent(map[string]any{
		"success":       true,
		"serverName":    kp.ServerName,
		"format":        kp.Format,
		"echConfigList": kp.ECHConfigList,
		"echServerKeys": kp.ECHServerKeys,
		"echKeyPath":    kp.ECHKeyPath,
	})
}

func handleCertEnsure() {
	fs := flag.NewFlagSet("cert-ensure", flag.ExitOnError)
	reqJSON := fs.String("json", "", "CertRequest JSON")
	_ = fs.Parse(os.Args[2:])

	var req crypto.CertRequest
	if err := json.Unmarshal(readFlagOrStdin(*reqJSON), &req); err != nil {
		printErrorJSON(err.Error())
		return
	}
	st, err := crypto.EnsureSelfSignedCert(req)
	if err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSONIndent(st)
}

func handleCertStatus() {
	fs := flag.NewFlagSet("cert-status", flag.ExitOnError)
	reqJSON := fs.String("json", "", "CertRequest JSON")
	_ = fs.Parse(os.Args[2:])

	var req crypto.CertRequest
	if err := json.Unmarshal(readFlagOrStdin(*reqJSON), &req); err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSONIndent(crypto.InspectCertStatus(req))
}

func handleWarpRegister() {
	acc, err := crypto.RegisterWARPAccount()
	if err != nil {
		printErrorJSON(err.Error())
		return
	}
	printJSONIndent(map[string]any{
		"success":         true,
		"private_key":     acc.PrivateKey,
		"public_key":      acc.PublicKey,
		"address_v4":      acc.AddressV4,
		"address_v6":      acc.AddressV6,
		"peer_public_key": acc.PeerPublicKey,
		"endpoint":        acc.Endpoint,
		"reserved":        acc.Reserved,
	})
}

func handleCertMatches() {
	fs := flag.NewFlagSet("cert-matches", flag.ExitOnError)
	certPath := fs.String("cert", "", "Path to certificate PEM")
	domain := fs.String("domain", "", "Hostname or IP to verify")
	_ = fs.Parse(os.Args[2:])

	printJSON(map[string]any{"matches": crypto.CertMatchesDomain(*certPath, *domain)})
}
