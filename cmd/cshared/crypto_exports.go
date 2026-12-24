package main

/*
#include <stdlib.h>
*/
import "C"
import "github.com/blackalex1/sentinel-core/pkg/crypto"

//export SentinelGenerateX25519Keys
func SentinelGenerateX25519Keys() *C.char {
	kp, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(kp)
}

//export SentinelGenerateWireGuardKeys
func SentinelGenerateWireGuardKeys() *C.char {
	kp, err := crypto.GenerateWireGuardKeyPair()
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{
		"success":      true,
		"privateKey":   kp.PrivateKey,
		"publicKey":    kp.PublicKey,
		"preSharedKey": kp.PreSharedKey,
	})
}

//export SentinelGenerateVlessEncKeys
func SentinelGenerateVlessEncKeys() *C.char {
	keys, err := crypto.GenerateVlessEncKeys()
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{
		"success":  true,
		"x25519":   keys.X25519,
		"mlkem768": keys.MLKEM768,
	})
}

//export SentinelGenerateShadowsocksKey
func SentinelGenerateShadowsocksKey(method *C.char) *C.char {
	key, err := crypto.GenerateShadowsocksKey(safeGoString(method))
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{"success": true, "password": key})
}

//export SentinelGenerateMLDSA65Keys
func SentinelGenerateMLDSA65Keys() *C.char {
	kp, err := crypto.GenerateMLDSA65KeyPair()
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(map[string]any{
		"success": true,
		"seed":    kp.Seed,
		"verify":  kp.Verify,
	})
}

//export SentinelGenerateECHKeys
func SentinelGenerateECHKeys(serverName *C.char, format *C.char, outputPath *C.char) *C.char {
	kp, err := crypto.GenerateECHKeyPair(safeGoString(serverName), safeGoString(format), safeGoString(outputPath))
	if err != nil {
		return marshalErrorC(err.Error())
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
	return marshalJSONC(res)
}

//export SentinelEnsureSelfSignedCert
func SentinelEnsureSelfSignedCert(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[crypto.CertRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	status, err := crypto.EnsureSelfSignedCert(req)
	if err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalJSONC(status)
}

//export SentinelInspectCertStatus
func SentinelInspectCertStatus(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqC[crypto.CertRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(crypto.InspectCertStatus(req))
}

//export SentinelEncrypt
func SentinelEncrypt(data *C.char, secret *C.char) *C.char {
	v, err := crypto.NewVault(safeGoString(secret))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	payload, err := v.EncryptString(safeGoString(data))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(map[string]string{"payload": payload})
}

//export SentinelDecrypt
func SentinelDecrypt(payload *C.char, secret *C.char) *C.char {
	v, err := crypto.NewVault(safeGoString(secret))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	plain, err := v.DecryptString(safeGoString(payload))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(map[string]string{"plaintext": plain})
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
