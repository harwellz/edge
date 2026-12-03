package main

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Sharing with family away from home: the owner's app (proof: LAN seal or the
// relay proxy AEAD) asks for a one-time code, shows it as a QR, and the new
// phone claims it through the relay. The QR carries no token. Claiming creates
// a member with tokens of its own (members.go), so the owner can revoke that
// one person later. The claim answer is sealed with the code, so the relay
// never sees the tokens, and the code dies after one claim or pairingCodeTTL.
const (
	shareIssuePath    = "/api/edgecam/share"
	membersPath       = "/api/edgecam/members"
	membersRevokePath = "/api/edgecam/members/revoke"
	shareClaimType    = "share/claim"
	shareAnswerType   = "share/claimed"
	shareMaxCodes     = 16
)

type shareStore struct {
	mu    sync.Mutex
	codes map[string]shareCode // claim id -> code; the relay only sees the id
}

type shareCode struct {
	secret  string
	name    string
	expires time.Time
}

func (s *shareStore) issue(now time.Time, name string) (id, secret string, err error) {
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
	s.codes[id] = shareCode{secret, memberName(name), now.Add(pairingCodeTTL)}
	return id, secret, nil
}

// claim is one-time: a wrong or expired id is also forgotten.
func (s *shareStore) claim(id string, now time.Time) (secret, name string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code, found := s.codes[id]
	delete(s.codes, id)
	if !found || !code.expires.After(now) {
		return "", "", false
	}
	return code.secret, code.name, true
}

// edgeAPI answers the edge's own endpoints that ride the Frigate proxy paths
// (already authenticated: LAN seal or relay AEAD). caller is "" for the owner;
// members may not share further or manage the list. ok=false: not ours.
// GET only: HistoryTransport has no other verb, and every request is sealed
// (no browser, no CSRF); revoke is idempotent, so a replayed seal is harmless.
func (r *relayController) edgeAPI(method, target, caller string) (status int, body []byte, ok bool) {
	parsed, err := url.ParseRequestURI(target)
	if err != nil {
		return 0, nil, false
	}
	switch parsed.Path {
	case shareIssuePath, membersPath, membersRevokePath:
	default:
		return 0, nil, false
	}
	reply := func(status int, value any) (int, []byte, bool) {
		raw, _ := json.Marshal(value)
		return status, raw, true
	}
	if method != http.MethodGet {
		return reply(http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
	if caller != "" {
		return reply(http.StatusForbidden, map[string]string{"error": "owner only"})
	}
	query := parsed.Query()
	switch parsed.Path {
	case shareIssuePath:
		if len(r.members.all()) >= maxMembers {
			return reply(http.StatusConflict, map[string]string{"error": "member limit reached"})
		}
		id, secret, err := r.shares.issue(time.Now(), query.Get("name"))
		if err != nil {
			return reply(http.StatusInternalServerError, map[string]string{"error": "could not create share code"})
		}
		log.Printf("edge share code issued; expires in %s", pairingCodeTTL)
		return reply(http.StatusOK, map[string]any{
			"id": id, "code": secret, "expiresIn": int(pairingCodeTTL / time.Second),
		})
	case membersPath:
		list := []map[string]any{}
		for _, m := range r.members.all() {
			list = append(list, map[string]any{"id": m.ID, "name": m.Name, "created": m.Created})
		}
		return reply(http.StatusOK, list)
	default:
		if !r.revokeMember(strings.TrimSpace(query.Get("id"))) {
			return reply(http.StatusNotFound, map[string]string{"error": "no such member"})
		}
		return reply(http.StatusOK, map[string]string{"status": "revoked"})
	}
}

// answerShareClaim creates the member and replies on the relay with its pair
// response sealed by the code, or an error the relay passes through.
func (r *relayController) answerShareClaim(requestID string, payload json.RawMessage) {
	var input struct {
		ID string `json:"id"`
	}
	answer := map[string]string{"error": "invalid or expired share code"}
	if json.Unmarshal(payload, &input) == nil {
		if secret, name, ok := r.shares.claim(input.ID, time.Now()); !ok {
			log.Printf("edge share claim rejected: unknown, used or expired code")
		} else if m, err := r.members.add(name, time.Now()); err != nil {
			log.Printf("edge share claim failed: %v", err)
			answer = map[string]string{"error": "could not add member"}
		} else {
			plain, _ := json.Marshal(map[string]string{
				"deviceId":    r.identity.DeviceID,
				"clientToken": m.ClientToken,
				"relayToken":  m.RelayToken,
				"relayUrl":    r.httpRelayURL(),
			})
			if sealed, err := encryptProxyBytes(secret, plain); err == nil {
				answer = map[string]string{"value": base64.RawStdEncoding.EncodeToString(sealed)}
				// Before the answer: the new phone's first /edge/session must pass.
				r.syncMembers()
				log.Printf("edge share code claimed; member %s added", m.ID)
			}
		}
	}
	raw, _ := json.Marshal(answer)
	r.send(relayEnvelope{Type: shareAnswerType, SessionID: requestID, Payload: raw})
}
