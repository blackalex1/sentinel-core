package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/blackalex1/sentinel-core/pkg/security"
	"github.com/blackalex1/sentinel-core/pkg/security/detector"
	"github.com/blackalex1/sentinel-core/pkg/security/guard"
	"github.com/blackalex1/sentinel-core/pkg/security/ingest"
	"github.com/blackalex1/sentinel-core/pkg/security/netfilter"
	"github.com/blackalex1/sentinel-core/pkg/security/ssh"
	"github.com/blackalex1/sentinel-core/pkg/security/sysinspect"
)

func marshalOptionalJSONC(v any, isNil bool) *C.char {
	return C.CString(formatOptionalJSON(v, isNil))
}

//export SentinelGetSecuritySchema
func SentinelGetSecuritySchema(lang *C.char) *C.char {
	goLang := safeGoString(lang)
	if goLang == "" {
		goLang = "ru"
	}
	return marshalJSONC(security.GenerateSecuritySchema(goLang))
}

//export SentinelGetDefaultSecurityConfig
func SentinelGetDefaultSecurityConfig() *C.char {
	cfg := security.DefaultSecurityConfig()
	jsonStr, _ := cfg.ToJSON()
	return C.CString(jsonStr)
}

//export SentinelValidateSecurityConfig
func SentinelValidateSecurityConfig(configJSON *C.char) *C.char {
	if _, err := security.FromJSON(safeGoString(configJSON)); err != nil {
		return marshalJSONC(map[string]any{"valid": false, "error": err.Error()})
	}
	return C.CString(`{"valid": true}`)
}

//export SentinelValidateRuleOrConfig
func SentinelValidateRuleOrConfig(ruleOrConfig *C.char) *C.char {
	valid, msg := security.ValidateRuleOrConfig(safeGoString(ruleOrConfig))
	return marshalJSONC(map[string]any{"valid": valid, "message": msg})
}

//export SentinelAuditConnection
func SentinelAuditConnection(reqJSON *C.char) *C.char {
	req, errPtr := unmarshalReqErrOnlyC[security.SecurityAuditRequest](reqJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(security.GetDefaultSecurityEngine().AuditConnection(req))
}

//export SentinelGetPortShieldCatalog
func SentinelGetPortShieldCatalog(lang *C.char) *C.char {
	goLang := safeGoString(lang)
	if goLang == "" {
		goLang = "ru"
	}
	return marshalJSONC(security.GetPortShieldCatalog(goLang))
}

//export SentinelConfigureSecurityPolicy
func SentinelConfigureSecurityPolicy(policyJSON *C.char) *C.char {
	policy, errPtr := unmarshalReqC[security.SecurityPolicyConfig](policyJSON)
	if errPtr != nil {
		return errPtr
	}
	security.GetDefaultSecurityEngine().ConfigurePolicy(policy)
	return marshalSuccessC()
}

//export SentinelGetSecurityPolicy
func SentinelGetSecurityPolicy() *C.char {
	return marshalJSONC(security.GetDefaultSecurityEngine().GetPolicy())
}

//export SentinelIngestCoreLog
func SentinelIngestCoreLog(logLine *C.char) *C.char {
	verdict := security.GetDefaultSecurityEngine().IngestCoreLog(safeGoString(logLine))
	return marshalOptionalJSONC(verdict, verdict == nil)
}

//export SentinelGetBlockedApps
func SentinelGetBlockedApps() *C.char {
	return marshalJSONC(security.GetDefaultSecurityEngine().GetBlockedEntities())
}

//export SentinelUnblockApp
func SentinelUnblockApp(callerID *C.char) *C.char {
	if id := safeGoString(callerID); id != "" {
		security.GetDefaultSecurityEngine().UnblockEntity(id)
	}
	return marshalSuccessC()
}

//export SentinelUnblockAllApps
func SentinelUnblockAllApps() *C.char {
	security.GetDefaultSecurityEngine().UnblockAllEntities()
	return marshalSuccessC()
}

//export SentinelGetPcapStatus
func SentinelGetPcapStatus() *C.char {
	return marshalJSONC(security.GetDefaultSecurityEngine().GetPcapStatus())
}

//export SentinelStopPcapCapture
func SentinelStopPcapCapture() *C.char {
	security.GetDefaultSecurityEngine().StopPcapSession()
	return marshalSuccessC()
}

//export SentinelParseIptablesLine
func SentinelParseIptablesLine(line *C.char, vpnVMID C.int) *C.char {
	ev := netfilter.ParseIptablesLine(safeGoString(line), int(vpnVMID))
	return marshalOptionalJSONC(ev, ev == nil)
}

//export SentinelClassifyConnection
func SentinelClassifyConnection(eventJSON *C.char, policyJSON *C.char, lang *C.char) *C.char {
	ev, errPtr := unmarshalReqErrOnlyC[netfilter.IptablesEvent](eventJSON)
	if errPtr != nil {
		return errPtr
	}

	policy := netfilter.DefaultClassifierPolicy()
	if goPolJSON := safeGoString(policyJSON); goPolJSON != "" {
		if err := json.Unmarshal([]byte(goPolJSON), &policy); err != nil {
			return marshalErrOnlyC("invalid policy JSON: " + err.Error())
		}
	}

	return marshalJSONC(netfilter.ClassifyConnection(ev, policy, safeGoString(lang)))
}

//export SentinelFindRealVPNClientIP
func SentinelFindRealVPNClientIP(proto *C.char, containerIP *C.char, dstIP *C.char, sport C.int, dpt C.int, conntrackDump *C.char) *C.char {
	return C.CString(netfilter.FindRealVPNClientIP(safeGoString(proto), safeGoString(containerIP), safeGoString(dstIP), int(sport), int(dpt), safeGoString(conntrackDump)))
}

//export SentinelFindXrayClientEmail
func SentinelFindXrayClientEmail(linesJSON *C.char, clientIP *C.char, dstIP *C.char, dstPort C.int, maxAgeSec C.int) *C.char {
	lines, errPtr := unmarshalReqErrOnlyC[[]string](linesJSON)
	if errPtr != nil {
		return errPtr
	}
	email, ip, tag := detector.FindEmailAndIPInXrayLog(lines, safeGoString(clientIP), safeGoString(dstIP), int(dstPort), int(maxAgeSec))
	return marshalJSONC(map[string]string{
		"email":       email,
		"ip":          ip,
		"inbound_tag": tag,
	})
}

//export SentinelFindHysteriaClientEmail
func SentinelFindHysteriaClientEmail(linesJSON *C.char, dstIP *C.char, dstPort C.int, maxAgeSec C.int) *C.char {
	lines, errPtr := unmarshalReqErrOnlyC[[]string](linesJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(map[string]string{
		"email": detector.FindEmailInHysteriaLog(lines, safeGoString(dstIP), int(dstPort), int(maxAgeSec)),
	})
}

//export SentinelFindClientIPForEmail
func SentinelFindClientIPForEmail(linesJSON *C.char, email *C.char, maxAgeSec C.int) *C.char {
	lines, errPtr := unmarshalReqErrOnlyC[[]string](linesJSON)
	if errPtr != nil {
		return errPtr
	}
	return marshalJSONC(map[string]string{
		"ip": detector.FindClientIPForEmailInHysteriaLog(lines, safeGoString(email), int(maxAgeSec)),
	})
}

//export SentinelParseAuthLogLine
func SentinelParseAuthLogLine(line *C.char) *C.char {
	ev, ok := ssh.ParseAuthLine(safeGoString(line))
	return marshalOptionalJSONC(ev, !ok || ev == nil)
}

//export SentinelParseRouterConntrackLine
func SentinelParseRouterConntrackLine(line *C.char) *C.char {
	ev := netfilter.ParseRouterConntrackLine(safeGoString(line))
	return marshalOptionalJSONC(ev, ev == nil)
}

//export SentinelParseRouterIptablesLine
func SentinelParseRouterIptablesLine(line *C.char) *C.char {
	ev := netfilter.ParseRouterIptablesLine(safeGoString(line))
	return marshalOptionalJSONC(ev, ev == nil)
}

//export SentinelParseRouterFilterlogLine
func SentinelParseRouterFilterlogLine(line *C.char) *C.char {
	ev := netfilter.ParseRouterFilterlogLine(safeGoString(line))
	return marshalOptionalJSONC(ev, ev == nil)
}

//export SentinelStartSecurityPipeline
func SentinelStartSecurityPipeline(configJSON *C.char) *C.char {
	cfg := ingest.DefaultPipelineConfig()
	if goCfgJSON := safeGoString(configJSON); goCfgJSON != "" {
		if err := json.Unmarshal([]byte(goCfgJSON), &cfg); err != nil {
			return marshalErrorC("invalid pipeline config JSON: " + err.Error())
		}
	}

	pipeline := ingest.GetDefaultSecurityPipeline()
	pipeline.Configure(cfg)
	if err := pipeline.Start(context.Background()); err != nil {
		return marshalErrorC(err.Error())
	}
	return marshalSuccessC()
}

//export SentinelPollSecurityEvent
func SentinelPollSecurityEvent(timeoutMs C.int) *C.char {
	timeout := time.Duration(int(timeoutMs)) * time.Millisecond
	return C.CString(ingest.GetDefaultEventDispatcher().PopEventJSON(timeout))
}

//export SentinelStopSecurityPipeline
func SentinelStopSecurityPipeline() *C.char {
	ingest.GetDefaultSecurityPipeline().Stop()
	return marshalSuccessC()
}

//export SentinelProcessTrafficLine
func SentinelProcessTrafficLine(source *C.char, line *C.char) *C.char {
	goSource := safeGoString(source)
	goLine := safeGoString(line)
	pipeline := ingest.GetDefaultSecurityPipeline()

	var ev *ingest.SecurityEvent
	switch goSource {
	case "proxmox_iptables":
		ev = pipeline.ProcessProxmoxIptablesLine(goLine)
	case "router_conntrack":
		ev = pipeline.ProcessRouterConntrackLine(goLine)
	case "router_syslog":
		ev = pipeline.ProcessRouterIptablesLine(goLine)
	case "router_filterlog":
		ev = pipeline.ProcessRouterFilterlogLine(goLine)
	case "auth_ssh":
		ev = pipeline.ProcessAuthLogLine(goLine)
	default:
		if strings.HasPrefix(goSource, "core:") {
			pipeline.ProcessProxyCoreLine(strings.TrimPrefix(goSource, "core:"), goLine)
			return C.CString(`{"processed": true}`)
		}
	}

	return marshalOptionalJSONC(ev, ev == nil)
}

//export SentinelConfigureRouterThreatDetector
func SentinelConfigureRouterThreatDetector(configJSON *C.char) *C.char {
	if strings.TrimSpace(safeGoString(configJSON)) == "" {
		return marshalSuccessC()
	}

	cfg, errPtr := unmarshalReqC[struct {
		ScanLimit        int      `json:"scan_limit"`
		BurstLimit1m     int      `json:"burst_limit_1m"`
		BurstLimit3m     int      `json:"burst_limit_3m"`
		TargetBruteLimit int      `json:"target_brute_limit"`
		WindowMinutes    int      `json:"window_minutes"`
		SensitivePorts   []int    `json:"sensitive_ports"`
		GatewayIPs       []string `json:"gateway_ips"`
	}](configJSON)
	if errPtr != nil {
		return errPtr
	}

	var win time.Duration
	if cfg.WindowMinutes > 0 {
		win = time.Duration(cfg.WindowMinutes) * time.Minute
	}

	d := netfilter.GetDefaultRouterThreatDetector()
	d.Configure(cfg.ScanLimit, cfg.BurstLimit1m, cfg.BurstLimit3m, cfg.TargetBruteLimit, win, cfg.SensitivePorts)
	if len(cfg.SensitivePorts) > 0 {
		d.SetSensitivePorts(cfg.SensitivePorts)
	}
	if len(cfg.GatewayIPs) > 0 {
		d.SetGatewayIPs(cfg.GatewayIPs)
	}
	return marshalSuccessC()
}

//export SentinelConfigureSecurityPipeline
func SentinelConfigureSecurityPipeline(configJSON *C.char) *C.char {
	cfg := ingest.DefaultPipelineConfig()
	if goCfgJSON := safeGoString(configJSON); strings.TrimSpace(goCfgJSON) != "" {
		if err := json.Unmarshal([]byte(goCfgJSON), &cfg); err != nil {
			return marshalErrorC("invalid pipeline config JSON: " + err.Error())
		}
	}
	ingest.GetDefaultSecurityPipeline().UpdatePolicy(cfg)
	return marshalSuccessC()
}

//export SentinelProcessAuthLogLineScoped
func SentinelProcessAuthLogLineScoped(scope *C.char, line *C.char) *C.char {
	ev, _ := ssh.GetDefaultSSHMonitor().ProcessScopedLineDetailed(safeGoString(scope), safeGoString(line))
	return marshalOptionalJSONC(ev, ev == nil)
}

//export SentinelResetAuthScope
func SentinelResetAuthScope(scope *C.char) *C.char {
	ssh.GetDefaultSSHMonitor().ResetScope(safeGoString(scope))
	return marshalSuccessC()
}

//export SentinelEvaluateAlertThrottle
func SentinelEvaluateAlertThrottle(namespace *C.char, alertKey *C.char, stormKey *C.char, cooldownSec C.int, stormWindowSec C.int, stormLimit C.int) *C.char {
	res := guard.GetDefaultAlertThrottleManager().Evaluate(
		safeGoString(namespace),
		safeGoString(alertKey),
		safeGoString(stormKey),
		int(cooldownSec),
		int(stormWindowSec),
		int(stormLimit),
	)
	return marshalJSONC(res)
}

//export SentinelResetAlertThrottle
func SentinelResetAlertThrottle(namespace *C.char) *C.char {
	guard.GetDefaultAlertThrottleManager().Reset(safeGoString(namespace))
	return marshalSuccessC()
}

//export SentinelIsPrivateIP
func SentinelIsPrivateIP(ip *C.char) *C.char {
	return marshalJSONC(map[string]bool{"is_private": netfilter.IsPrivateIP(safeGoString(ip))})
}

func validationRespC(norm string, err error) *C.char {
	return C.CString(formatValidationRespJSON(norm, err))
}

//export SentinelValidateIPNoZone
func SentinelValidateIPNoZone(ip *C.char) *C.char {
	norm, err := netfilter.ValidateIPNoZone(safeGoString(ip))
	return validationRespC(norm, err)
}

//export SentinelValidateIPOrPortRule
func SentinelValidateIPOrPortRule(rule *C.char) *C.char {
	norm, err := netfilter.ValidateIPOrPortRule(safeGoString(rule))
	return validationRespC(norm, err)
}

//export SentinelParseProcNetTCP
func SentinelParseProcNetTCP(content *C.char) *C.char {
	conns := sysinspect.ParseProcNetTCPContent(safeGoString(content))
	if conns == nil {
		return C.CString("[]")
	}
	return marshalJSONC(conns)
}

//export SentinelFindLocalBotSocketPorts
func SentinelFindLocalBotSocketPorts(botPID C.int, targetIP *C.char, commFilter *C.char) *C.char {
	ports := sysinspect.FindLocalBotSocketPorts(int(botPID), safeGoString(targetIP), safeGoString(commFilter))
	if ports == nil {
		return C.CString("[]")
	}
	return marshalJSONC(ports)
}

//export SentinelMatchSSProcessByPort
func SentinelMatchSSProcessByPort(ssOutput *C.char, targetPort C.int) *C.char {
	return marshalJSONC(sysinspect.MatchSSProcessByPort(safeGoString(ssOutput), int(targetPort)))
}

//export SentinelParseSSHKeygenList
func SentinelParseSSHKeygenList(stdout *C.char) *C.char {
	return marshalJSONC(sysinspect.ParseSSHKeygenList(safeGoString(stdout)))
}

//export SentinelParseAnsibleInventory
func SentinelParseAnsibleInventory(content *C.char) *C.char {
	return marshalJSONC(sysinspect.ParseAnsibleInventory(safeGoString(content)))
}

//export SentinelExtractIptablesDeleteArgs
func SentinelExtractIptablesDeleteArgs(saveStdout *C.char, iptBin *C.char, tag *C.char, prefixesJSON *C.char) *C.char {
	var prefixes []string
	if rawPfx := safeGoString(prefixesJSON); strings.TrimSpace(rawPfx) != "" {
		_ = json.Unmarshal([]byte(rawPfx), &prefixes)
	}
	cmds := netfilter.ExtractIptablesDeleteArgs(safeGoString(saveStdout), safeGoString(iptBin), safeGoString(tag), prefixes)
	if cmds == nil {
		return C.CString("[]")
	}
	return marshalJSONC(cmds)
}

//export SentinelExtractRouterBlockedIPs
func SentinelExtractRouterBlockedIPs(stdout *C.char) *C.char {
	return marshalJSONC(netfilter.ExtractRouterBlockedIPs(safeGoString(stdout)))
}


