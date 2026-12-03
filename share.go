package main

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Sharing with family away from home: the paired app (proof: LAN seal or the
// relay proxy AEAD) asks for a one-time code, shows it as a QR, and the new
// phone claims it through the relay. The QR carries no token. The claim answer
// is sealed with the code, so the relay never sees the profile, and the code
// dies after one claim or pairingCodeTTL, like the /pairing QR.
const (
	shareIssuePath  = "/api/edgecam/share"
	shareClaimType  = "share/claim"
	shareAnswerType = "share/claimed"
	shareMaxCodes   = 16
)

type shareStore struct {
	mu    sync.Mutex
	codes map[string]shareCode // claim id -> code; the relay only sees the id
}

type shareCode struct {
	secret  string
	expires time.Time
}

func (s *shareStore) issue(now time.Time) (id, secret string, err error) {
	raw := make([]byte, 16+24)
	if _, err := pairingRandomRead(raw); err != nil {
		return "", "", err
	}
	id = base64.RawURLEncoding.EncodeToString(raw[:16])
	secret = base64.RawURLEncoding.EncodeToString(raw[16:])
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.codes == nil {
		s.codes = make(map[string]shareCode)
	}
	for existing, code := range s.codes {
		if !code.expires.After(now) || len(s.codes) >= shareMaxCodes {
			delete(s.codes, existing)
		}
	}
	s.codes[id] = shareCode{secret, now.Add(pairingCodeTTL)}
	return id, secret, nil
}

// claim is one-time: a wrong or expired id is also forgotten.
func (s *shareStore) claim(id string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code, ok := s.codes[id]
	delete(s.codes, id)
	if !ok || !code.expires.After(now) {
		return "", false
	}
	return code.secret, true
}

// edgeAPI answers the edge's own endpoints that ride the Frigate proxy paths
// (both already authenticated: LAN seal or relay AEAD). ok=false: not ours.
func (r *relayController) edgeAPI(method, path string) (status int, body []byte, ok bool) {
	if strings.SplitN(path, "?", 2)[0] != shareIssuePath {
		return 0, nil, false
	}
	if method != http.MethodGet {
		return http.StatusMethodNotAllowed, []byte(`{"error":"method not allowed"}`), true
	}
	id, secret, err := r.shares.issue(time.Now())
	if err != nil {
		return http.StatusInternalServerError, []byte(`{"error":"could not create share code"}`), true
	}
	body, _ = json.Marshal(map[string]any{
		"id": id, "code": secret, "expiresIn": int(pairingCodeTTL / time.Second),
	})
	log.Printf("edge share code issued; expires in %s", pairingCodeTTL)
	return http.StatusOK, body, true
}

// answerShareClaim replies on the relay with the pair response sealed by the
// code, or an error the relay passes through unchanged.
func (r *relayController) answerShareClaim(requestID string, payload json.RawMessage) {
	var input struct {
		ID string `json:"id"`
	}
	answer := map[string]string{"error": "invalid or expired share code"}
	if json.Unmarshal(payload, &input) == nil {
		if secret, ok := r.shares.claim(input.ID, time.Now()); ok {
			plain, _ := json.Marshal(map[string]string{
				"deviceId":    r.identity.DeviceID,
				"clientToken": r.identity.ClientToken,
				"relayToken":  r.identity.RelayToken,
				"relayUrl":    r.httpRelayURL(),
			})
			if sealed, err := encryptProxyBytes(secret, plain); err == nil {
				answer = map[string]string{"value": base64.RawStdEncoding.EncodeToString(sealed)}
				log.Printf("edge share code claimed")
			}
		} else {
			log.Printf("edge share claim rejected: unknown, used or expired code")
		}
	}
	raw, _ := json.Marshal(answer)
	r.send(relayEnvelope{Type: shareAnswerType, SessionID: requestID, Payload: raw})
}
