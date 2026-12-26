package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/TheEnf0rcer/agentscope/internal/config"
	"github.com/TheEnf0rcer/agentscope/internal/domain"
	"github.com/TheEnf0rcer/agentscope/internal/ids"
	"github.com/TheEnf0rcer/agentscope/internal/tracing"
)

// Identity is the per-request identity and trace context derived from headers.
type Identity struct {
	SessionID    string
	AgentID      string
	AgentName    string
	Role         string
	TraceID      string
	ParentSpanID string
	Untrusted    bool
	// Trusted is true when the identity came from a verified agent credential.
	Trusted    bool
	AuthMethod string
}

// IdentityFromRequest derives AgentScope identity from convenience headers with legacy fallbacks.
func IdentityFromRequest(r *http.Request) Identity {
	session := strings.TrimSpace(r.Header.Get("X-AgentScope-Session"))
	if session == "" {
		session = strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	}
	if session == "" || len(session) > 128 {
		session = ids.New("sess")
	}
	agent := strings.TrimSpace(r.Header.Get("X-AgentScope-Agent"))
	if agent == "" {
		agent = "anonymous-agent"
	}
	if len(agent) > 128 {
		agent = agent[:128]
	}
	role := strings.TrimSpace(r.Header.Get("X-AgentScope-Role"))
	if len(role) > 64 {
		role = role[:64]
	}
	traceID, parent := tracing.Resolve(r.Header.Get("Traceparent"), r.Header.Get("X-AgentScope-Trace-Id"), r.Header.Get("X-AgentScope-Parent-Span-Id"))
	untrusted := strings.EqualFold(strings.TrimSpace(r.Header.Get("X-AgentScope-Content-Trust")), "untrusted")
	return Identity{
		SessionID: session, AgentID: agent, Role: role, TraceID: traceID, ParentSpanID: parent,
		Untrusted: untrusted,
	}
}

// OriginAllowed permits absent Origin, same host, or explicitly configured origins.
func OriginAllowed(r *http.Request, cfg *config.Config) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	if sameHostOrigin(origin, r.Host) {
		return true
	}
	if cfg != nil {
		for _, allowed := range cfg.Server.AllowedOrigins {
			if strings.EqualFold(strings.TrimRight(strings.TrimSpace(allowed), "/"), strings.TrimRight(origin, "/")) {
				return true
			}
		}
	}
	return false
}

func sameHostOrigin(origin, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || host == "" {
		return false
	}
	return strings.EqualFold(u.Host, host)
}

// ValidateRequestHeaders enforces the 2026-07-28 request-metadata rules when modern
// headers or protocol version are in use. It returns an RPCError (code -32020) on mismatch.
func ValidateRequestHeaders(r *http.Request, req *RPCRequest, tool *domain.Tool) *RPCError {
	hpv := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	hmethod := strings.TrimSpace(r.Header.Get("Mcp-Method"))
	hname := r.Header.Get("Mcp-Name")
	hasParamHeader := false
	for k := range r.Header {
		if strings.HasPrefix(strings.ToLower(k), "mcp-param-") {
			hasParamHeader = true
			break
		}
	}
	modern := hpv == "2026-07-28" || req.MetaVersion == "2026-07-28" || hmethod != "" || hname != "" || (hasParamHeader && (hpv == "" || hpv == "2026-07-28" || req.MetaVersion == "2026-07-28"))
	if !modern {
		return nil
	}
	mismatch := func(detail string) *RPCError {
		return &RPCError{Code: CodeHeaderMismatch, Message: "Header mismatch: " + detail, HTTPStatus: 400, IDRaw: req.IDRaw}
	}
	if hpv == "" {
		return mismatch("MCP-Protocol-Version header is required")
	}
	if req.MetaVersion == "" {
		return mismatch("_meta[\"io.modelcontextprotocol/protocolVersion\"] is required")
	}
	if hpv != req.MetaVersion {
		return mismatch("MCP-Protocol-Version does not match _meta protocol version")
	}
	if hmethod == "" {
		return mismatch("Mcp-Method header is required")
	}
	if hmethod != req.Method {
		return mismatch("Mcp-Method does not match method")
	}
	switch req.Method {
	case "tools/call", "resources/read", "prompts/get":
		if req.TargetName == "" {
			return mismatch("request has no name or uri for Mcp-Name")
		}
		if hname == "" {
			return mismatch("Mcp-Name header is required for " + req.Method)
		}
		decoded, err := decodeHeaderValue(hname)
		if err != nil {
			return mismatch("Mcp-Name header is not valid base64")
		}
		if decoded != req.TargetName {
			return mismatch("Mcp-Name does not match the requested target")
		}
	}
	if req.Method == "tools/call" && tool != nil && len(tool.InputSchema) > 0 {
		if err := validateParamHeaders(r, req, tool.InputSchema); err != nil {
			return err
		}
	}
	return nil
}

func validateParamHeaders(r *http.Request, req *RPCRequest, schemaRaw json.RawMessage) *RPCError {
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(schemaRaw, &schema); err != nil || len(schema.Properties) == 0 {
		return nil
	}
	required := map[string]bool{}
	for _, r := range schema.Required {
		required[r] = true
	}
	mismatch := func(detail string) *RPCError {
		return &RPCError{Code: CodeHeaderMismatch, Message: "Header mismatch: " + detail, HTTPStatus: 400, IDRaw: req.IDRaw}
	}
	for propName, rawProp := range schema.Properties {
		var prop map[string]json.RawMessage
		if json.Unmarshal(rawProp, &prop) != nil {
			continue
		}
		marker, ok := prop["x-mcp-header"]
		if !ok {
			continue
		}
		headerName := propName
		var s string
		var obj struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(marker, &s) == nil && s != "" {
			headerName = s
		} else if json.Unmarshal(marker, &obj) == nil && obj.Name != "" {
			headerName = obj.Name
		}
		argRaw, hasArg := req.ParamsObj["arguments"]
		var args map[string]json.RawMessage
		if hasArg {
			_ = json.Unmarshal(argRaw, &args)
		}
		argVal, argPresent := args[propName]
		headerKey := "Mcp-Param-" + headerName
		vals := r.Header.Values(headerKey)
		headerPresent := len(vals) > 0 && strings.TrimSpace(vals[0]) != ""
		if !argPresent {
			if headerPresent {
				return mismatch(headerKey + " is set but argument " + propName + " is missing")
			}
			if required[propName] {
				return mismatch("missing " + headerKey + " header for required argument " + propName)
			}
			continue
		}
		if !headerPresent {
			return mismatch("missing " + headerKey + " header for argument " + propName)
		}
		decoded, err := decodeHeaderValue(vals[0])
		if err != nil {
			return mismatch(headerKey + " header is not valid base64")
		}
		if !headerMatchesArg(decoded, argVal) {
			return mismatch(headerKey + " does not match argument " + propName)
		}
	}
	return nil
}

func headerMatchesArg(headerVal string, argVal json.RawMessage) bool {
	t := bytes.TrimSpace(argVal)
	if len(t) == 0 {
		return headerVal == ""
	}
	switch t[0] {
	case '"':
		var s string
		if json.Unmarshal(t, &s) == nil {
			return headerVal == s
		}
	case 't', 'f':
		return strings.EqualFold(strings.TrimSpace(headerVal), string(t))
	default:
		hc := strings.TrimSpace(headerVal)
		ac := compactJSON(t)
		if hc == ac {
			return true
		}
		// Compare numeric values regardless of formatting (1 vs 1.0).
		var hf, af float64
		if json.Unmarshal([]byte(hc), &hf) == nil && json.Unmarshal(t, &af) == nil {
			return hf == af
		}
	}
	return false
}

// protocolVersionFor returns the effective protocol version recorded on traffic.
func protocolVersionFor(r *http.Request, req *RPCRequest) string {
	if v := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version")); v != "" {
		return truncateStr(v, 64)
	}
	if req != nil && req.MetaVersion != "" {
		return truncateStr(req.MetaVersion, 64)
	}
	return ""
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
