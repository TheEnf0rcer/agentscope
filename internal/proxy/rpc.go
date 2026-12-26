package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// JSON-RPC error codes used by AgentScope.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	CodePolicyDenied   = -32010
	CodeApprovalReject = -32011
	CodeApprovalExpire = -32012
	CodeUpstreamDown   = -32013
	CodeHeaderMismatch = -32020
)

// RPCError is a JSON-RPC error detected by the proxy before or after forwarding.
type RPCError struct {
	Code       int
	Message    string
	HTTPStatus int
	IDRaw      json.RawMessage
}

// RPCRequest is one parsed JSON-RPC 2.0 request or notification.
type RPCRequest struct {
	Raw         []byte
	Method      string
	IDRaw       json.RawMessage
	HasID       bool
	IDString    string
	ParamsObj   map[string]json.RawMessage
	Meta        map[string]json.RawMessage
	ToolName    string
	Arguments   json.RawMessage
	TargetName  string // params.name for tools/call or prompts/get, params.uri for resources/read
	Untrusted   bool
	MetaVersion string
}

// ParseRequest validates one JSON-RPC message. Batches, responses from clients, and
// malformed envelopes are rejected with protocol errors.
func ParseRequest(body []byte) (*RPCRequest, *RPCError) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, &RPCError{Code: CodeParseError, Message: "Parse error: empty body", HTTPStatus: 400}
	}
	if trimmed[0] == '[' {
		return nil, &RPCError{Code: CodeInvalidRequest, Message: "Invalid Request: batch requests are not supported", HTTPStatus: 400}
	}
	if trimmed[0] != '{' {
		return nil, &RPCError{Code: CodeParseError, Message: "Parse error: body must be a JSON object", HTTPStatus: 400}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, &RPCError{Code: CodeParseError, Message: "Parse error: malformed JSON", HTTPStatus: 400}
	}
	req := &RPCRequest{Raw: trimmed, ParamsObj: map[string]json.RawMessage{}}
	var idRaw json.RawMessage
	if raw, ok := obj["id"]; ok {
		idRaw = bytes.TrimSpace(raw)
		if !validJSONRPCID(idRaw) {
			return nil, &RPCError{Code: CodeInvalidRequest, Message: "Invalid Request: id must be a string, number, or null", HTTPStatus: 400}
		}
		req.HasID = true
		req.IDRaw = append(json.RawMessage(nil), idRaw...)
		req.IDString = idString(idRaw)
	}
	var jsonrpc string
	if raw, ok := obj["jsonrpc"]; ok {
		_ = json.Unmarshal(raw, &jsonrpc)
	}
	bad := func(msg string) (*RPCRequest, *RPCError) {
		return nil, &RPCError{Code: CodeInvalidRequest, Message: "Invalid Request: " + msg, HTTPStatus: 400, IDRaw: req.IDRaw}
	}
	if jsonrpc != "2.0" {
		return bad("jsonrpc must be \"2.0\"")
	}
	methodRaw, hasMethod := obj["method"]
	if !hasMethod {
		if _, hasResult := obj["result"]; hasResult {
			return bad("clients must not send JSON-RPC responses")
		}
		if _, hasError := obj["error"]; hasError {
			return bad("clients must not send JSON-RPC responses")
		}
		return bad("missing method")
	}
	if err := json.Unmarshal(methodRaw, &req.Method); err != nil || strings.TrimSpace(req.Method) == "" || len(req.Method) > 256 {
		return bad("method must be a non-empty string")
	}
	if raw, ok := obj["params"]; ok {
		if t := bytes.TrimSpace(raw); len(t) > 0 && string(t) != "null" && t[0] == '{' {
			_ = json.Unmarshal(raw, &req.ParamsObj)
		}
	}
	if raw, ok := req.ParamsObj["_meta"]; ok {
		_ = json.Unmarshal(raw, &req.Meta)
		if v, ok := req.Meta["agentscope/untrusted"]; ok {
			var b bool
			if json.Unmarshal(v, &b) == nil && b {
				req.Untrusted = true
			}
		}
		if v, ok := req.Meta["io.modelcontextprotocol/protocolVersion"]; ok {
			_ = json.Unmarshal(v, &req.MetaVersion)
		}
	}
	switch req.Method {
	case "tools/call":
		if req.ParamsObj == nil {
			return nil, &RPCError{Code: CodeInvalidParams, Message: "Invalid params: tools/call requires a params object", HTTPStatus: 400, IDRaw: req.IDRaw}
		}
		nameRaw, ok := req.ParamsObj["name"]
		if !ok {
			return nil, &RPCError{Code: CodeInvalidParams, Message: "Invalid params: tools/call requires params.name", HTTPStatus: 400, IDRaw: req.IDRaw}
		}
		if err := json.Unmarshal(nameRaw, &req.ToolName); err != nil || strings.TrimSpace(req.ToolName) == "" || len(req.ToolName) > 200 {
			return nil, &RPCError{Code: CodeInvalidParams, Message: "Invalid params: params.name must be a non-empty string", HTTPStatus: 400, IDRaw: req.IDRaw}
		}
		req.TargetName = req.ToolName
		args := json.RawMessage("{}")
		if raw, ok := req.ParamsObj["arguments"]; ok {
			t := bytes.TrimSpace(raw)
			if len(t) > 0 && string(t) != "null" {
				if t[0] != '{' {
					return nil, &RPCError{Code: CodeInvalidParams, Message: "Invalid params: params.arguments must be an object", HTTPStatus: 400, IDRaw: req.IDRaw}
				}
				args = append(json.RawMessage(nil), raw...)
			}
		}
		req.Arguments = args
	case "resources/read":
		req.TargetName = stringParam(req.ParamsObj, "uri")
	case "prompts/get":
		req.TargetName = stringParam(req.ParamsObj, "name")
	}
	return req, nil
}

func stringParam(obj map[string]json.RawMessage, key string) string {
	if obj == nil {
		return ""
	}
	raw, ok := obj[key]
	if !ok {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func validJSONRPCID(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	switch raw[0] {
	case '"':
		var s string
		return json.Unmarshal(raw, &s) == nil
	case 'n':
		return string(raw) == "null"
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		return dec.Decode(&n) == nil && string(n) == string(raw)
	default:
		return false
	}
}

func idString(raw json.RawMessage) string {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return ""
	}
	if t[0] == '"' {
		var s string
		if json.Unmarshal(t, &s) == nil {
			return s
		}
	}
	return string(t)
}

// ErrorResponse builds a JSON-RPC error object that preserves the request id.
func ErrorResponse(idRaw json.RawMessage, code int, message string, data any) []byte {
	var id any = nil
	if len(idRaw) > 0 {
		id = json.RawMessage(idRaw)
	}
	errObj := map[string]any{"code": code, "message": message}
	if data != nil {
		errObj["data"] = data
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": errObj})
	return b
}

// decodeHeaderValue decodes MCP's =?base64?...?= header encoding.
func decodeHeaderValue(v string) (string, error) {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "=?base64?") && strings.HasSuffix(v, "?=") {
		inner := strings.TrimSuffix(strings.TrimPrefix(v, "=?base64?"), "?=")
		dec, err := base64.StdEncoding.DecodeString(inner)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(inner)
			if err != nil {
				return "", fmt.Errorf("invalid base64 header value")
			}
		}
		return string(dec), nil
	}
	return v, nil
}

func compactJSON(raw json.RawMessage) string {
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return strings.TrimSpace(string(raw))
	}
	return b.String()
}
