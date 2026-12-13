package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"

	"github.com/blackalex1/sentinel-core/pkg/crypto"
)

//export SentinelGenerateX25519Keys
func SentinelGenerateX25519Keys() *C.char {
	kp, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		errResp, _ := json.Marshal(map[string]string{"error": err.Error()})
		return C.CString(string(errResp))
	}
	respBytes, _ := json.Marshal(kp)
	return C.CString(string(respBytes))
}

//export SentinelGenerateWireGuardKeys
func SentinelGenerateWireGuardKeys() *C.char {
	kp, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	res := map[string]any{
		"success":      true,
		"privateKey":   kp.PrivateKey,
		"publicKey":    kp.PublicKey,
		"preSharedKey": kp.PreSharedKey,
	}
	respBytes, _ := json.Marshal(res)
	return C.CString(string(respBytes))
}

//export SentinelGenerateVlessEncKeys
func SentinelGenerateVlessEncKeys() *C.char {
	keys, err := crypto.GenerateVlessEncKeys()
	if err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	res := map[string]any{
		"success":  true,
		"x25519":   keys.X25519,
		"mlkem768": keys.MLKEM768,
	}
	bytes, _ := json.Marshal(res)
	return C.CString(string(bytes))
}

//export SentinelGenerateShadowsocksKey
func SentinelGenerateShadowsocksKey(method *C.char) *C.char {
	m := safeGoString(method)
	key, err := crypto.GenerateShadowsocksKey(m)
	if err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	res, _ := json.Marshal(map[string]any{"success": true, "password": key})
	return C.CString(string(res))
}

//export SentinelGenerateMLDSA65Keys
func SentinelGenerateMLDSA65Keys() *C.char {
	kp, err := crypto.GenerateMLDSA65KeyPair()
	if err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	res, _ := json.Marshal(map[string]any{
		"success": true,
		"seed":    kp.Seed,
		"verify":  kp.Verify,
	})
	return C.CString(string(res))
}

//export SentinelGenerateECHKeys
func SentinelGenerateECHKeys(serverName *C.char, format *C.char, outputPath *C.char) *C.char {
	kp, err := crypto.GenerateECHKeyPair(safeGoString(serverName), safeGoString(format), safeGoString(outputPath))
	if err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	res := map[string]any{
		"success":       true,
		"serverName":    kp.ServerName,
		"format":        kp.Format,
		"echConfigList": kp.ECHConfigList,
		"echServerKeys": kp.ECHServerKeys,
	}
	if kp.ECHKeyPath != "" {
		res["echKeyPath"] = kp.ECHKeyPath
	}
	data, _ := json.Marshal(res)
	return C.CString(string(data))
}

//export SentinelEnsureSelfSignedCert
func SentinelEnsureSelfSignedCert(reqJSON *C.char) *C.char {
	var req crypto.CertRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	status, err := crypto.EnsureSelfSignedCert(req)
	if err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	data, _ := json.Marshal(status)
	return C.CString(string(data))
}

//export SentinelInspectCertStatus
func SentinelInspectCertStatus(reqJSON *C.char) *C.char {
	var req crypto.CertRequest
	if err := json.Unmarshal([]byte(safeGoString(reqJSON)), &req); err != nil {
		errResp, _ := json.Marshal(map[string]any{"success": false, "error": err.Error()})
		return C.CString(string(errResp))
	}
	status := crypto.InspectCertStatus(req)
	data, _ := json.Marshal(status)
	return C.CString(string(data))
}

//export SentinelEncrypt
func SentinelEncrypt(data *C.char, secret *C.char) *C.char {
	plain := safeGoString(data)
	sec := safeGoString(secret)
	v, err := crypto.NewVault(sec)
	if err != nil {
		errResp, _ := json.Marshal(map[string]string{"error": err.Error()})
		return C.CString(string(errResp))
	}
	payload, err := v.EncryptString(plain)
	if err != nil {
		errResp, _ := json.Marshal(map[string]string{"error": err.Error()})
		return C.CString(string(errResp))
	}
	res, _ := json.Marshal(map[string]string{"payload": payload})
	return C.CString(string(res))
}

//export SentinelDecrypt
func SentinelDecrypt(payload *C.char, secret *C.char) *C.char {
	cipherPayload := safeGoString(payload)
	sec := safeGoString(secret)
	v, err := crypto.NewVault(sec)
	if err != nil {
		errResp, _ := json.Marshal(map[string]string{"error": err.Error()})
		return C.CString(string(errResp))
	}
	plain, err := v.DecryptString(cipherPayload)
	if err != nil {
		errResp, _ := json.Marshal(map[string]string{"error": err.Error()})
		return C.CString(string(errResp))
	}
	res, _ := json.Marshal(map[string]string{"plaintext": plain})
	return C.CString(string(res))
}

//export SentinelRegisterWARP
func SentinelRegisterWARP() *C.char {
	acc, err := crypto.RegisterWARPAccount()
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{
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

//export SentinelCertMatchesDomain
func SentinelCertMatchesDomain(certPath *C.char, domain *C.char) *C.char {
	return marshalJSONC(map[string]any{
		"matches": crypto.CertMatchesDomain(safeGoString(certPath), safeGoString(domain)),
	})
}
