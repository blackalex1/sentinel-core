package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/ast"
	"github.com/blackalex1/sentinel-core/pkg/builder"
	"github.com/blackalex1/sentinel-core/pkg/diagnostics"
	"github.com/blackalex1/sentinel-core/pkg/i18n"
	"github.com/blackalex1/sentinel-core/pkg/parser"
)

//export SentinelSetLanguage
func SentinelSetLanguage(lang *C.char) *C.char {
	goLang := safeGoString(lang)
	i18n.SetLocale(i18n.Locale(strings.ToLower(strings.TrimSpace(goLang))))
	return marshalJSONC(map[string]any{
		"success":  true,
		"language": string(i18n.GetLocale()),
	})
}

//export SentinelGetLanguage
func SentinelGetLanguage() *C.char {
	return marshalJSONC(map[string]any{
		"success":  true,
		"language": string(i18n.GetLocale()),
	})
}

//export SentinelLoadLocalesDir
func SentinelLoadLocalesDir(dirPath *C.char) *C.char {
	if err := i18n.LoadLocalesDir(safeGoString(dirPath)); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalSuccessC()
}

//export SentinelBuildConfig
func SentinelBuildConfig(specJSON *C.char) *C.char {
	spec, errPtr := unmarshalReqErrOnlyC[ast.ConfigSpec](specJSON)
	if errPtr != nil {
		return errPtr
	}
	res, err := builder.BuildClientConfig(&spec)
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(res)
}

//export SentinelBuildServerConfig
func SentinelBuildServerConfig(specJSON *C.char) *C.char {
	spec, errPtr := unmarshalReqErrOnlyC[ast.ConfigSpec](specJSON)
	if errPtr != nil {
		return errPtr
	}
	cfg, err := builder.BuildServerConfigFromSpec(&spec)
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(map[string]string{"config": cfg})
}

//export SentinelParseURI
func SentinelParseURI(rawURI *C.char) *C.char {
	profile, err := parser.ParseURI(safeGoString(rawURI))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(profile)
}

//export SentinelParseSubscription
func SentinelParseSubscription(subscriptionContent *C.char) *C.char {
	profiles, err := parser.ParseSubscription(safeGoString(subscriptionContent))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(profiles)
}

//export SentinelBatchCheckProxies
func SentinelBatchCheckProxies(proxiesJSON *C.char, targetHost *C.char, targetPort C.int, useTLS C.int, timeoutMs C.int, concurrency C.int) *C.char {
	proxies := parseProxyListInput(safeGoString(proxiesJSON))
	tOut := time.Duration(timeoutMs) * time.Millisecond
	if tOut <= 0 {
		tOut = 3500 * time.Millisecond
	}
	return marshalJSONC(diagnostics.BatchCheckProxies(proxies, safeGoString(targetHost), int(targetPort), useTLS != 0, tOut, int(concurrency)))
}

//export SentinelFindFastestProxy
func SentinelFindFastestProxy(proxiesJSON *C.char, targetHost *C.char, targetPort C.int, useTLS C.int, timeoutMs C.int, concurrency C.int) *C.char {
	proxies := parseProxyListInput(safeGoString(proxiesJSON))
	tOut := time.Duration(timeoutMs) * time.Millisecond
	if tOut <= 0 {
		tOut = 3500 * time.Millisecond
	}
	best := diagnostics.FindFastestWorkingProxy(proxies, safeGoString(targetHost), int(targetPort), useTLS != 0, tOut, int(concurrency))
	if best == nil {
		return C.CString("null")
	}
	return marshalJSONC(best)
}

//export SentinelBuildFailoverClientConfig
func SentinelBuildFailoverClientConfig(profilesJSON *C.char, targetCoreStr *C.char, socksPort C.int, httpPort C.int, healthCheckURL *C.char) *C.char {
	var profiles []*ast.ServerProfile
	if err := json.Unmarshal([]byte(safeGoString(profilesJSON)), &profiles); err != nil {
		return marshalErrOnlyC(fmt.Sprintf("invalid profiles JSON: %v", err))
	}
	coreName := ast.TargetCore(safeGoString(targetCoreStr))
	if coreName == "" {
		coreName = ast.CoreSingBox
	}
	res, err := builder.BuildFailoverClientConfig(profiles, coreName, int(socksPort), int(httpPort), safeGoString(healthCheckURL))
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(res)
}

//export SentinelGenerateURI
func SentinelGenerateURI(profileJSON *C.char) *C.char {
	p, errPtr := unmarshalReqErrOnlyC[ast.ServerProfile](profileJSON)
	if errPtr != nil {
		return errPtr
	}
	uri, err := parser.GenerateURI(&p)
	if err != nil {
		return marshalErrOnlyC(err.Error())
	}
	return marshalJSONC(map[string]string{"uri": uri})
}
