package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const webhookPath = "/_mcp/events/"

var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validDNSName(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (s *server) eventDestination(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 2048 && visible(raw, 2048) && u.Scheme == "https" &&
		u.Host == u.Hostname() && strings.EqualFold(u.Hostname(), s.cfg.eventHost) && u.User == nil &&
		u.Path != "" && !strings.ContainsAny(raw, "#\\")
}

func eventSecret(raw string) ([]byte, bool) {
	encoded, ok := strings.CutPrefix(raw, "whsec_")
	secret, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return secret, ok && err == nil && len(secret) >= 24 && len(secret) <= 64
}

func (s *server) eventCipher() cipher.AEAD {
	block, _ := aes.NewCipher(s.cfg.eventKey)
	seal, _ := cipher.NewGCMWithRandomNonce(block)
	return seal
}

func (s *server) upstreamEventSecret(id string) []byte {
	mac := hmac.New(sha256.New, s.cfg.eventKey)
	_, _ = mac.Write([]byte("mcp upstream webhook\x00" + id))
	return mac.Sum(nil)
}

func (s *server) eventBinding(id string) map[string]any {
	return map[string]any{"id": id, "issuer": s.cfg.issuer, "resource": s.cfg.resource}
}

func (s *server) proxyEventRequest(w http.ResponseWriter, r *http.Request, rpc upstreamRPC, ownerID string) {
	ctx := r.Context()
	var name, destination, encodedSecret string
	var delivery map[string]json.RawMessage
	if !canonicalKeys(rpc.Params, "name", "delivery", "arguments", "ttlMs") || json.Unmarshal(rpc.Params["name"], &name) != nil || name == "" || !visible(name, 128) ||
		json.Unmarshal(rpc.Params["delivery"], &delivery) != nil || !canonicalKeys(delivery, "url", "secret", "mode") ||
		json.Unmarshal(delivery["url"], &destination) != nil || !s.eventDestination(destination) {
		writeRPCError(w, rpc.ID, -32602, "Invalid event or callback destination")
		return
	}
	arguments := rpc.Params["arguments"]
	var filter map[string]any
	if len(arguments) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(arguments))
		decoder.UseNumber()
		if decoder.Decode(&filter) != nil {
			writeRPCError(w, rpc.ID, -32602, "Invalid event arguments")
			return
		}
	}
	if filter == nil {
		filter = map[string]any{}
	}
	canonical, _ := json.Marshal(filter)
	id := challenge(strings.Join([]string{s.cfg.issuer, s.cfg.resource, ownerID, name, destination, string(canonical)}, "\x00"))
	upstreamURL := s.cfg.resourceURL.Scheme + "://" + s.cfg.resourceURL.Host + webhookPath + id
	delivery["url"], _ = json.Marshal(upstreamURL)
	db := s.db.orm.WithContext(ctx)
	var row proxySubscription
	if rpc.Method == "events/subscribe" {
		var mode string
		if json.Unmarshal(delivery["mode"], &mode) != nil || mode != "webhook" || json.Unmarshal(delivery["secret"], &encodedSecret) != nil {
			writeRPCError(w, rpc.ID, -32602, "Invalid webhook delivery settings")
			return
		}
		secret, ok := eventSecret(encodedSecret)
		if !ok {
			writeRPCError(w, rpc.ID, -32602, "Invalid webhook signing secret")
			return
		}
		ttl := (24 * time.Hour).Milliseconds()
		if raw := rpc.Params["ttlMs"]; raw != nil {
			var requested int64
			if json.Unmarshal(raw, &requested) != nil || requested <= 0 {
				writeRPCError(w, rpc.ID, -32602, "Invalid event lifetime")
				return
			}
			ttl = min(ttl, requested)
		}
		rpc.Params["ttlMs"], _ = json.Marshal(ttl)
		proof := randomValue()
		payload, _ := json.Marshal(map[string]string{"type": "verification", "challenge": proof})
		status, acknowledgement := s.forwardEvent(ctx, destination, secret, "msg_verification_"+randomValue(), "sub_"+id, payload)
		var reply struct{ Challenge string }
		if status < 200 || status > 299 || json.Unmarshal(acknowledgement, &reply) != nil || !equalSecret(reply.Challenge, proof) {
			writeJSON(w, http.StatusOK, map[string]any{
				"jsonrpc": "2.0", "id": rpc.ID, "error": map[string]any{
					"code": -32015, "message": "Callback verification failed", "data": map[string]string{"reason": "challenge_failed"},
				},
			})
			return
		}
		row = proxySubscription{ID: id, OwnerID: ownerID, OAuthFamilyID: oauthFamilyID(ownerID), Issuer: s.cfg.issuer, Resource: s.cfg.resource,
			Callback: destination, Secret: s.eventCipher().Seal(nil, nil, secret, []byte(id)), Generation: randomValue(), ExpiresAt: time.Now().UTC().Add(time.Duration(ttl) * time.Millisecond)}
		change := clause.OnConflict{Columns: []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{"secret", "generation", "expires_at", "ready"})}
		if err := db.Clauses(change).Create(&row).Error; err != nil {
			writeRPCError(w, rpc.ID, -32603, "Subscription storage unavailable")
			return
		}
		delivery["secret"], _ = json.Marshal("whsec_" + base64.StdEncoding.EncodeToString(s.upstreamEventSecret(id)))
	} else {
		if err := db.Where(s.eventBinding(id)).Delete(&proxySubscription{}).Error; err != nil {
			writeRPCError(w, rpc.ID, -32603, "Subscription storage unavailable")
			return
		}
		delete(delivery, "secret")
	}
	rpc.Params["delivery"], _ = json.Marshal(delivery)
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "method": rpc.Method, "params": rpc.Params})
	response := s.upstreamJSON(r, body)
	resultData, ok := response.result()
	if !ok {
		writeRPCError(w, rpc.ID, -32603, "Unexpected upstream subscription response")
		return
	}
	if row.ID != "" && resultData != nil {
		var upstreamExpiry time.Time
		if raw := resultData["refreshBefore"]; raw != nil && json.Unmarshal(raw, &upstreamExpiry) == nil && upstreamExpiry.Before(row.ExpiresAt) {
			row.ExpiresAt = upstreamExpiry
		}
		result := db.Model(&row).Where(s.eventBinding(id)).Where(map[string]any{"generation": row.Generation}).
			Updates(map[string]any{"ready": true, "expires_at": row.ExpiresAt})
		if result.Error != nil || result.RowsAffected != 1 {
			writeRPCError(w, rpc.ID, -32603, "Subscription state changed")
			return
		}
		resultData["id"], _ = json.Marshal("sub_" + id)
		resultData["refreshBefore"], _ = json.Marshal(row.ExpiresAt)
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": resultData})
		return
	}
	response.forward(w)
}

func webhookSignature(secret []byte, id, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = io.WriteString(mac, id+"."+timestamp+".")
	_, _ = mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (s *server) forwardEvent(ctx context.Context, destination string, secret []byte, id, subscriptionID string, body []byte) (int, []byte) {
	req, err := http.NewRequestWithContext(ctx, "POST", destination, bytes.NewReader(body))
	if err != nil {
		return http.StatusBadGateway, nil
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Webhook-Id", id)
	req.Header.Set("Webhook-Timestamp", timestamp)
	req.Header.Set("Webhook-Signature", webhookSignature(secret, id, timestamp, body))
	if subscriptionID != "" {
		req.Header.Set("X-MCP-Subscription-Id", subscriptionID)
	}
	resp, err := s.eventHTTP.Do(req)
	if err != nil {
		return http.StatusServiceUnavailable, nil
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(reply) > 4096 {
		return http.StatusBadGateway, nil
	}
	return resp.StatusCode, reply
}

func (s *server) receiveEvent(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.EscapedPath(), webhookPath)
	eventID := r.Header.Get("Webhook-Id")
	stamp := r.Header.Get("Webhook-Timestamp")
	epoch, err := strconv.ParseInt(stamp, 10, 64)
	if !opaqueValue.MatchString(id) || eventID == "" || !visible(eventID, 256) || err != nil ||
		epoch < time.Now().Add(-5*time.Minute).Unix() || epoch > time.Now().Add(5*time.Minute).Unix() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mediatedLimit))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	expected := webhookSignature(s.upstreamEventSecret(id), eventID, stamp, body)
	valid := false
	for signature := range strings.FieldsSeq(r.Header.Get("Webhook-Signature")) {
		valid = equalSecret(expected, signature) || valid
	}
	if !valid {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var message struct{ Type, Challenge string }
	if json.Unmarshal(body, &message) != nil || (message.Type == "verification" && (message.Challenge == "" || !visible(message.Challenge, 512))) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var sub proxySubscription
	status := http.StatusGone
	err = s.db.transaction(r.Context(), func(tx *gorm.DB) error {
		binding := s.eventBinding(id)
		err := tx.Where(binding).Take(&sub).Error
		if errors.Is(err, errMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		if strings.HasPrefix(sub.OwnerID, staticOwnerPrefix) {
			if !equalSecret(sub.OwnerID, s.staticOwnerID()) {
				return nil
			}
		} else {
			family := tokenFamily{ID: sub.OwnerID}
			// The shared lock orders the outbound send against grant revocation.
			err = tx.Clauses(clause.Locking{Strength: "SHARE"}).Where(map[string]any{
				"issuer": s.cfg.issuer, "resource": s.cfg.resource, "revoked": false,
			}).Where(unexpired(time.Now())).Take(&family).Error
			if errors.Is(err, errMissing) {
				return nil
			}
			if err != nil {
				return err
			}
		}
		err = tx.Clauses(writeLock).Where(binding).Where(unexpired(time.Now())).Take(&sub).Error
		if errors.Is(err, errMissing) {
			return nil
		}
		if err != nil {
			return err
		}

		if message.Type == "verification" && message.Challenge != "" {
			status = http.StatusOK
			return nil
		}
		if !sub.Ready {
			status = http.StatusServiceUnavailable
			return nil
		}
		receipt := proxyReceipt{SubscriptionID: id, ID: digest(eventID)}
		if err = tx.Take(&receipt).Error; err == nil {
			status = http.StatusNoContent
			return nil
		} else if !errors.Is(err, errMissing) {
			return err
		}
		secret, err := s.eventCipher().Open(nil, nil, sub.Secret, []byte(id))
		if err != nil {
			return err
		}
		if !s.eventDestination(sub.Callback) {
			return nil
		}
		status, _ = s.forwardEvent(r.Context(), sub.Callback, secret, eventID, "sub_"+id, body)
		switch {
		case status >= 200 && status <= 299:
			return tx.Create(&receipt).Error
		case status == http.StatusGone:
			return tx.Delete(&sub).Error
		case status >= 300 && status <= 399:
			status = http.StatusBadGateway
		}
		return nil
	})
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if status == http.StatusOK && message.Type == "verification" {
		writeJSON(w, status, map[string]string{"challenge": message.Challenge})
		return
	}
	w.WriteHeader(status)
}
