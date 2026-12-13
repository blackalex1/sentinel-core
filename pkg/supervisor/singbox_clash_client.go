package supervisor

import (
	"io"
	"net/http"
	"strings"
)

type clashConnSnapshot struct {
	ID       string   `json:"id"`
	Download int64    `json:"download"`
	Upload   int64    `json:"upload"`
	User     string   `json:"user"`
	Username string   `json:"username"`
	Email    string   `json:"email"`
	UUID     string   `json:"uuid"`
	Chains   []string `json:"chains"`
	Metadata struct {
		User        string   `json:"user"`
		InboundUser string   `json:"inboundUser"`
		ClientUser  string   `json:"clientUser"`
		Username    string   `json:"username"`
		AuthUser    string   `json:"auth_user"`
		Name        string   `json:"name"`
		Email       string   `json:"email"`
		Client      string   `json:"client"`
		UUID        string   `json:"uuid"`
		Outbound    string   `json:"outbound"`
		Chains      []string `json:"chains"`
		SourceIP    string   `json:"sourceIP"`
		SourcePort  string   `json:"sourcePort"`
		Source_IP   string   `json:"source_ip"`
		ClientIP    string   `json:"clientIP"`
		RemoteHost  string   `json:"host"`
	} `json:"metadata"`
}

type clashProxyEntry struct {
	Type string   `json:"type"`
	Name string   `json:"name"`
	Now  string   `json:"now"`
	All  []string `json:"all"`
}

type clashProxiesResp struct {
	Proxies map[string]clashProxyEntry `json:"proxies"`
}

func clashHTTPRequest(client *http.Client, method, rawURL, secret string, body io.Reader, headers map[string]string) (*http.Response, error) {
	if client == nil {
		client = localHTTPClient
	}
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if s := strings.TrimSpace(secret); s != "" {
		req.Header.Set("Authorization", "Bearer "+s)
	}
	return client.Do(req)
}

func normalizeClashBaseURL(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return ""
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		if strings.HasPrefix(trimmed, ":") {
			trimmed = "127.0.0.1" + trimmed
		} else if strings.HasPrefix(trimmed, "0.0.0.0:") {
			trimmed = "127.0.0.1:" + strings.TrimPrefix(trimmed, "0.0.0.0:")
		}
		trimmed = "http://" + trimmed
	}
	return trimmed
}

func indexOfString(slice []string, val string) int {
	for i, item := range slice {
		if item == val {
			return i
		}
	}
	return -1
}
