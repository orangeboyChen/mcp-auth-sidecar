package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"gorm.io/gorm"
)

var (
	fieldName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	toolName  = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
)

const staticOwnerPrefix = "static:"

func (s *server) staticOwnerID() string {
	if len(s.cfg.staticDigest) == 0 {
		return ""
	}
	return staticOwnerPrefix + hex.EncodeToString(s.cfg.staticDigest)
}

func oauthFamilyID(ownerID string) *string {
	if strings.HasPrefix(ownerID, staticOwnerPrefix) {
		return nil
	}
	return &ownerID
}

const mediatedLimit = 1 << 20

type upstreamRPC struct {
	JSONRPC string
	Method  string
	ID      json.RawMessage
	Params  map[string]json.RawMessage
}

type rpcCapture struct {
	header http.Header
	bytes.Buffer
	status int
	full   bool
}

func (w *rpcCapture) Header() http.Header  { return w.header }
func (w *rpcCapture) WriteHeader(code int) { w.status = code }
func (w *rpcCapture) Write(data []byte) (int, error) {
	if w.full || len(data) > mediatedLimit-w.Len() {
		w.full = true
		return len(data), nil
	}
	return w.Buffer.Write(data)
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, message string) {
	writeJSON(w, http.StatusOK, map[string]any{
		"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message},
	})
}

// Reject alternate spellings of protocol fields before passing the request
// across independent JSON decoders.
func canonicalKeys(fields map[string]json.RawMessage, names ...string) bool {
	for key := range fields {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return false
			}
		}
	}
	return true
}

func (s *server) mediateMCP(w http.ResponseWriter, r *http.Request, body []byte, ownerID string) bool {
	// A key-authenticated upstream sees one principal. Inspect requests that
	// need narrower authorization before sending the shared key.
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	encoding := r.Header.Values("Content-Encoding")
	var rpc upstreamRPC
	var envelope map[string]json.RawMessage
	if err != nil || media != "application/json" || (len(encoding) != 0 && (len(encoding) != 1 || !strings.EqualFold(encoding[0], "identity"))) ||
		!jsontext.Value(body).IsValid() || json.Unmarshal(body, &envelope) != nil || !canonicalKeys(envelope, "jsonrpc", "method", "id", "params") ||
		json.Unmarshal(body, &rpc) != nil || rpc.JSONRPC != "2.0" || rpc.Method == "" {
		http.Error(w, "Expected an uncompressed MCP JSON request", http.StatusBadRequest)
		return true
	}
	if methods := r.Header.Values("Mcp-Method"); len(methods) > 1 || (len(methods) == 1 && methods[0] != rpc.Method) {
		http.Error(w, "MCP method mismatch", http.StatusBadRequest)
		return true
	}
	switch rpc.Method {
	case "events/subscribe", "events/unsubscribe":
		if len(s.cfg.eventKey) == 0 || ownerID == "" || len(rpc.ID) == 0 {
			writeRPCError(w, rpc.ID, -32603, "Event forwarding is unavailable")
			return true
		}
		s.proxyEventRequest(w, r, rpc, ownerID)
		return true
	case "tools/call":
		if len(s.cfg.approvalFields) > 0 {
			return s.proxyApprovalRequest(w, r, rpc, ownerID, body)
		}
	}
	return false
}

func (s *server) upstreamJSON(r *http.Request, body []byte) *rpcCapture {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	r = r.Clone(context.WithValue(ctx, identityContextKey{}, upstreamIdentity{apiKey: s.cfg.upstreamAPIKey}))
	r.Header.Del("Accept-Encoding")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	w := &rpcCapture{header: make(http.Header), status: http.StatusOK}
	s.proxy.ServeHTTP(w, r)
	return w
}

func (w *rpcCapture) result() (map[string]json.RawMessage, bool) {
	contentType, _, _ := mime.ParseMediaType(w.header.Get("Content-Type"))
	var result struct{ Result map[string]json.RawMessage }
	if w.full || w.status != http.StatusOK || contentType != "application/json" || json.Unmarshal(w.Bytes(), &result) != nil {
		return nil, false
	}
	return result.Result, true
}

func (w *rpcCapture) forward(dst http.ResponseWriter) {
	for k, values := range w.header {
		dst.Header()[k] = values
	}
	dst.WriteHeader(w.status)
	_, _ = dst.Write(w.Bytes())
}

func (s *server) approvalValues(fields map[string]json.RawMessage) (map[string]string, bool) {
	result := make(map[string]string)
	for _, field := range s.cfg.approvalFields {
		found := false
		for name, raw := range fields {
			if !strings.EqualFold(name, field) {
				continue
			}
			var value string
			if found || json.Unmarshal(raw, &value) != nil || !visible(value, 512) || value == "" {
				return nil, false
			}
			found = true
			result[name] = value
		}
	}
	return result, true
}

func (s *server) approvalCipher() cipher.AEAD {
	key := sha256.Sum256([]byte("mcp upstream approval\x00" + s.cfg.upstreamAPIKey))
	block, _ := aes.NewCipher(key[:])
	seal, _ := cipher.NewGCMWithRandomNonce(block)
	return seal
}

func (s *server) isPreviewTool(name string) bool {
	for _, pattern := range s.cfg.approvalPreviewTools {
		if prefix, ok := strings.CutSuffix(pattern, "*"); (ok && strings.HasPrefix(name, prefix)) || pattern == name {
			return true
		}
	}
	return false
}

func (s *server) proxyApprovalRequest(w http.ResponseWriter, r *http.Request, rpc upstreamRPC, ownerID string, body []byte) bool {
	var inbound struct {
		Params struct {
			Name      string
			Arguments map[string]json.RawMessage
		}
	}
	if !canonicalKeys(rpc.Params, "name", "arguments") || json.Unmarshal(body, &inbound) != nil {
		writeRPCError(w, rpc.ID, -32602, "Invalid tool arguments")
		return true
	}
	if names := r.Header.Values("Mcp-Name"); len(names) > 1 || (len(names) == 1 && names[0] != inbound.Params.Name) {
		writeRPCError(w, rpc.ID, -32602, "MCP tool name mismatch")
		return true
	}
	values, valid := s.approvalValues(inbound.Params.Arguments)
	if !valid {
		writeRPCError(w, rpc.ID, -32602, "Invalid approval ID")
		return true
	}
	preview := s.isPreviewTool(inbound.Params.Name)
	if len(values) == 0 && !preview {
		return false
	}
	if len(rpc.ID) == 0 || ownerID == "" {
		writeRPCError(w, rpc.ID, -32603, "Approval-protected tool calls require an authenticated request with an ID")
		return true
	}
	authorization := s.db.orm.WithContext(r.Context()).Where(map[string]any{
		"family_id": ownerID, "issuer": s.cfg.issuer, "resource": s.cfg.resource,
	})
	for field, value := range values {
		row := proxyApproval{Digest: digest(value)}
		if err := authorization.Session(&gorm.Session{}).Where(unexpired(time.Now())).Take(&row).Error; err != nil {
			writeRPCError(w, rpc.ID, -32603, "Approval is unavailable for this credential")
			return true
		}
		upstreamID, err := s.approvalCipher().Open(nil, nil, row.UpstreamID, []byte(row.Digest))
		if err != nil {
			writeRPCError(w, rpc.ID, -32603, "Approval is unavailable for this credential")
			return true
		}
		inbound.Params.Arguments[field], _ = json.Marshal(string(upstreamID))
	}
	if len(values) > 0 {
		rpc.Params["arguments"], _ = json.Marshal(inbound.Params.Arguments)
		body, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "method": rpc.Method, "params": rpc.Params})
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	if !preview {
		return false
	}
	upstream := s.upstreamJSON(r, body)
	result, ok := upstream.result()
	if !ok {
		writeRPCError(w, rpc.ID, -32603, "Unexpected upstream response")
		return true
	}
	if result == nil {
		upstream.forward(w)
		return true
	}
	aliases := map[string]string{}
	replace := func(object map[string]json.RawMessage) bool {
		output, ok := s.approvalValues(object)
		if !ok {
			return false
		}
		for field, original := range output {
			alias, found := aliases[original]
			if !found {
				alias = randomValue()
				key := digest(alias)
				row := proxyApproval{OwnerID: ownerID, OAuthFamilyID: oauthFamilyID(ownerID), Digest: key, Issuer: s.cfg.issuer, Resource: s.cfg.resource,
					UpstreamID: s.approvalCipher().Seal(nil, nil, []byte(original), []byte(key)),
					ExpiresAt:  time.Now().Add(30 * time.Minute)}
				if err := s.db.orm.WithContext(r.Context()).Create(&row).Error; err != nil {
					return false
				}
				aliases[original] = alias
			}
			object[field], _ = json.Marshal(alias)
		}
		return true
	}
	var structured map[string]json.RawMessage
	if raw := result["structuredContent"]; raw != nil && json.Unmarshal(raw, &structured) == nil && structured != nil {
		if !replace(structured) {
			writeRPCError(w, rpc.ID, -32603, "Approval storage unavailable")
			return true
		}
		result["structuredContent"], _ = json.Marshal(structured)
	}
	var contents []map[string]json.RawMessage
	if json.Unmarshal(result["content"], &contents) == nil && contents != nil {
		for _, item := range contents {
			var kind, text string
			var object map[string]json.RawMessage
			if json.Unmarshal(item["type"], &kind) != nil || kind != "text" ||
				json.Unmarshal(item["text"], &text) != nil || json.Unmarshal([]byte(text), &object) != nil || object == nil {
				continue
			}
			if !replace(object) {
				writeRPCError(w, rpc.ID, -32603, "Approval storage unavailable")
				return true
			}
			encoded, _ := json.Marshal(object)
			item["text"], _ = json.Marshal(string(encoded))
		}
		result["content"], _ = json.Marshal(contents)
	}
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result})
	return true
}
