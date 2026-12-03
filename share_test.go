package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestShareCodesAreOneTimeAndExpire(t *testing.T) {
	var store shareStore
	now := time.Now()
	id, secret, err := store.issue(now)
	if err != nil || id == "" || secret == "" || id == secret {
		t.Fatalf("issue = %q %q %v", id, secret, err)
	}
	if got, ok := store.claim(id, now); !ok || got != secret {
		t.Fatalf("first claim = %q %v", got, ok)
	}
	if _, ok := store.claim(id, now); ok {
		t.Fatal("second claim accepted")
	}
	late, _, _ := store.issue(now)
	if _, ok := store.claim(late, now.Add(pairingCodeTTL)); ok {
		t.Fatal("expired claim accepted")
	}
	if _, ok := store.claim("unknown", now); ok {
		t.Fatal("unknown id accepted")
	}
}

func TestShareIssueAnswersOnlyItsOwnPath(t *testing.T) {
	r := newRelayController("wss://relay.example", "", deriveIdentity("root"), &streamManager{})
	if _, _, ok := r.edgeAPI(http.MethodGet, "/api/events"); ok {
		t.Fatal("Frigate path intercepted")
	}
	status, body, ok := r.edgeAPI(http.MethodGet, shareIssuePath)
	var issued struct {
		ID, Code  string
		ExpiresIn int
	}
	if !ok || status != http.StatusOK || json.Unmarshal(body, &issued) != nil ||
		issued.ID == "" || issued.Code == "" || issued.ExpiresIn != 300 {
		t.Fatalf("issue = %d %s", status, body)
	}
	if strings.Contains(string(body), r.identity.ClientToken) || strings.Contains(string(body), r.identity.RelayToken) {
		t.Fatal("issue leaked a token")
	}
}

func TestShareClaimAnswerIsSealedWithTheCode(t *testing.T) {
	received := make(chan []byte, 2)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		conn, err := upgrader.Upgrade(w, req, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			received <- raw
		}
	}))
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	identity := deriveIdentity("root")
	r := newRelayController("wss://relay.example", "", identity, &streamManager{})
	r.conn = conn
	id, secret, _ := r.shares.issue(time.Now())

	answer := func() (relayEnvelope, map[string]string) {
		t.Helper()
		var envelope relayEnvelope
		var payload map[string]string
		select {
		case raw := <-received:
			_ = json.Unmarshal(raw, &envelope)
			_ = json.Unmarshal(envelope.Payload, &payload)
		case <-time.After(2 * time.Second):
			t.Fatal("no answer")
		}
		return envelope, payload
	}

	r.answerShareClaim("req-1", json.RawMessage(`{"id":"`+id+`"}`))
	envelope, payload := answer()
	if envelope.Type != shareAnswerType || envelope.SessionID != "req-1" {
		t.Fatalf("envelope = %+v", envelope)
	}
	if strings.Contains(string(envelope.Payload), identity.ClientToken) {
		t.Fatal("relay can read the client token")
	}
	sealed, _ := base64.RawStdEncoding.DecodeString(payload["value"])
	plain, err := decryptProxyPayload(secret, mustJSON(t, base64.RawStdEncoding.EncodeToString(sealed)))
	var pair map[string]string
	if err != nil || json.Unmarshal(plain, &pair) != nil ||
		pair["clientToken"] != identity.ClientToken || pair["relayUrl"] != "https://relay.example" {
		t.Fatalf("opened = %s err=%v", plain, err)
	}

	r.answerShareClaim("req-2", json.RawMessage(`{"id":"`+id+`"}`))
	if _, payload := answer(); payload["error"] == "" || payload["value"] != "" {
		t.Fatalf("reused code answered %v", payload)
	}
}

func mustJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
