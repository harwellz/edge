package main

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Members are the people the owner shared the edge with (share.go). Each has
// random tokens of its own, so the owner can revoke one person: the edge stops
// opening their seals and the relay stops admitting their RelayToken.
//
// The wire format does not name the sender: the edge tries the owner key, then
// each member key (AES-GCM fails fast on a wrong key), and answers every
// session/channel with the key that opened it. The member id "" is the owner.
const (
	maxMembers         = 16
	maxMemberNameRunes = 40
	membersSyncType    = "relay/members"
)

type member struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	ClientToken string `json:"client_token"`
	RelayToken  string `json:"relay_token"`
	Created     int64  `json:"created"`
	aead        cipher.AEAD
}

type memberStore struct {
	mu   sync.Mutex
	path string
	list []*member
}

func loadMembers(path string) (*memberStore, error) {
	store := &memberStore{path: path}
	raw, err := identityReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &store.list); err != nil {
		return nil, err
	}
	for _, m := range store.list {
		if m.aead, err = proxyAEAD(m.ClientToken); err != nil {
			return nil, err
		}
	}
	return store, nil
}

func (s *memberStore) save() error {
	raw, _ := json.Marshal(s.list)
	return identityWriteFile(s.path, raw, 0600)
}

func memberName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) {
		return "Người nhà"
	}
	if runes := []rune(name); len(runes) > maxMemberNameRunes {
		name = string(runes[:maxMemberNameRunes])
	}
	return name
}

func (s *memberStore) add(name string, now time.Time) (*member, error) {
	if s == nil {
		return nil, errors.New("members disabled")
	}
	raw := make([]byte, 8+32+32)
	if _, err := pairingRandomRead(raw); err != nil {
		return nil, err
	}
	m := &member{
		ID:          base64.RawURLEncoding.EncodeToString(raw[:8]),
		Name:        memberName(name),
		ClientToken: base64.RawURLEncoding.EncodeToString(raw[8:40]),
		RelayToken:  base64.RawURLEncoding.EncodeToString(raw[40:]),
		Created:     now.Unix(),
	}
	var err error
	if m.aead, err = proxyAEAD(m.ClientToken); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.list) >= maxMembers {
		return nil, errors.New("member limit reached")
	}
	s.list = append(s.list, m)
	if err := s.save(); err != nil {
		s.list = s.list[:len(s.list)-1]
		return nil, err
	}
	return m, nil
}

func (s *memberStore) revoke(id string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, m := range s.list {
		if m.ID == id {
			s.list = append(s.list[:i:i], s.list[i+1:]...)
			if err := s.save(); err != nil {
				// Keep it revoked in memory: the next save retries, a restart would not.
				log.Printf("edge members: could not persist revoke: %v", err)
			}
			return true
		}
	}
	return false
}

func (s *memberStore) all() []*member {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*member(nil), s.list...)
}

func (s *memberStore) find(id string) *member {
	for _, m := range s.all() {
		if m.ID == id {
			return m
		}
	}
	return nil
}

// MARK: - keys per sender

func (r *relayController) ownerAEAD() cipher.AEAD {
	if r.proxyCipher != nil {
		return r.proxyCipher
	}
	aead, _ := proxyAEAD(r.identity.ClientToken)
	return aead
}

// aeadFor is nil for a revoked member: nothing more is sealed for them.
func (r *relayController) aeadFor(memberID string) cipher.AEAD {
	if memberID == "" {
		return r.ownerAEAD()
	}
	if m := r.members.find(memberID); m != nil {
		return m.aead
	}
	return nil
}

func (r *relayController) openAny(sealed []byte) ([]byte, string, bool) {
	try := func(aead cipher.AEAD) ([]byte, bool) {
		if aead == nil || len(sealed) < aead.NonceSize() {
			return nil, false
		}
		plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
		return plain, err == nil
	}
	if plain, ok := try(r.ownerAEAD()); ok {
		return plain, "", true
	}
	for _, m := range r.members.all() {
		if plain, ok := try(m.aead); ok {
			return plain, m.ID, true
		}
	}
	return nil, "", false
}

func (r *relayController) encryptFor(memberID string, plain []byte) ([]byte, error) {
	aead := r.aeadFor(memberID)
	if aead == nil {
		return nil, errors.New("sender revoked")
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := pairingRandomRead(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, nil), nil
}

// bind ties a session or proxy channel to the sender that opened it; another
// sender's message on the same id is refused.
// shortcut: multiplexed channels the app never closes stay bound until the relay
// reconnects; fine at a few strings each, prune by age if that ever grows.
func (r *relayController) bind(routeID, memberID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.routes == nil {
		r.routes = make(map[string]string)
	}
	if current, ok := r.routes[routeID]; ok {
		return current == memberID
	}
	r.routes[routeID] = memberID
	return true
}

func (r *relayController) routeMember(routeID string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.routes[routeID]
}

func (r *relayController) unbind(routeID string) {
	r.mu.Lock()
	delete(r.routes, routeID)
	r.mu.Unlock()
}

// MARK: - relay sync and revoke

func relayTokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

// syncMembers tells the relay which member RelayTokens it may admit (hashes
// only). Sent on every connect and after each change.
func (r *relayController) syncMembers() {
	tokens := []string{}
	for _, m := range r.members.all() {
		tokens = append(tokens, relayTokenHash(m.RelayToken))
	}
	payload, _ := json.Marshal(map[string]any{"tokens": tokens})
	r.send(relayEnvelope{Type: membersSyncType, Payload: payload})
}

// revokeMember drops the member, tells the relay, and closes what they have open
// on the relay path. shortcut: a LAN live view already running is not cut
// (the next one is refused); track LAN sockets per member if that matters.
func (r *relayController) revokeMember(id string) bool {
	if !r.members.revoke(id) {
		return false
	}
	r.syncMembers()
	r.mu.Lock()
	var open []string
	for routeID, memberID := range r.routes {
		if memberID == id {
			open = append(open, routeID)
		}
	}
	r.mu.Unlock()
	for _, routeID := range open {
		r.closeSession(routeID)
		r.closeProxyChannel(routeID)
		r.closeProxy(routeID)
	}
	log.Printf("edge member revoked; closed %d open session(s)/channel(s)", len(open))
	return true
}
