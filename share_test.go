package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// capturedRelay is a controller whose relay socket records what the edge sends.
func capturedRelay(t *testing.T) (*relayController, func() relayEnvelope) {
	t.Helper()
	received := make(chan []byte, 16)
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
	t.Cleanup(server.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	r := newRelayController("wss://relay.example", "", deriveIdentity("root"), &streamManager{})
	r.conn = conn
	if r.members, err = loadMembers(filepath.Join(t.TempDir(), "members.json")); err != nil {
		t.Fatal(err)
	}
	next := func() relayEnvelope {
		t.Helper()
		var envelope relayEnvelope
		select {
		case raw := <-received:
			_ = json.Unmarshal(raw, &envelope)
		case <-time.After(2 * time.Second):
			t.Fatal("edge sent nothing")
		}
		return envelope
	}
	return r, next
}

func TestShareCodesAreOneTimeAndExpire(t *testing.T) {
	var store shareStore
	now := time.Now()
	id, secret, err := store.issue(now, " Mẹ ")
	if err != nil || id == "" || secret == "" || id == secret {
		t.Fatalf("issue = %q %q %v", id, secret, err)
	}
	if got, name, ok := store.claim(id, now); !ok || got != secret || name != "Mẹ" {
		t.Fatalf("first claim = %q %q %v", got, name, ok)
	}
	if _, _, ok := store.claim(id, now); ok {
		t.Fatal("second claim accepted")
	}
	late, _, _ := store.issue(now, "")
	if _, _, ok := store.claim(late, now.Add(pairingCodeTTL)); ok {
		t.Fatal("expired claim accepted")
	}
}

func TestEdgeAPIIsOwnerOnlyAndLeavesFrigatePathsAlone(t *testing.T) {
	r, _ := capturedRelay(t)
	if _, _, ok := r.edgeAPI(http.MethodGet, "/api/events", ""); ok {
		t.Fatal("Frigate path intercepted")
	}
	status, body, ok := r.edgeAPI(http.MethodGet, shareIssuePath+"?name=B%C3%A0", "")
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
	for _, path := range []string{shareIssuePath, membersPath, membersRevokePath + "?id=x"} {
		if status, _, _ := r.edgeAPI(http.MethodGet, path, "member1"); status != http.StatusForbidden {
			t.Errorf("member called %s: %d", path, status)
		}
	}
}

// The whole member lifecycle: claim -> own keys -> relay sync -> revoke.
func TestShareClaimCreatesARevocableMember(t *testing.T) {
	r, next := capturedRelay(t)
	id, secret, _ := r.shares.issue(time.Now(), "Mẹ")

	r.answerShareClaim("req-1", json.RawMessage(`{"id":"`+id+`"}`))
	sync := next()
	if sync.Type != membersSyncType {
		t.Fatalf("first message = %+v, want the relay sync before the answer", sync)
	}
	answer := next()
	if answer.Type != shareAnswerType || answer.SessionID != "req-1" {
		t.Fatalf("answer = %+v", answer)
	}
	var sealedAnswer map[string]string
	_ = json.Unmarshal(answer.Payload, &sealedAnswer)
	plain, err := decryptProxyPayload(secret, mustJSON(t, sealedAnswer["value"]))
	var pair map[string]string
	if err != nil || json.Unmarshal(plain, &pair) != nil {
		t.Fatalf("open answer: %v", err)
	}
	if pair["clientToken"] == r.identity.ClientToken || pair["relayToken"] == r.identity.RelayToken {
		t.Fatal("member got the owner's tokens")
	}
	var synced struct{ Tokens []string }
	_ = json.Unmarshal(sync.Payload, &synced)
	if len(synced.Tokens) != 1 || synced.Tokens[0] != relayTokenHash(pair["relayToken"]) {
		t.Fatalf("sync = %s", sync.Payload)
	}

	// The member's seal opens and names them; the session answers with their key.
	offer := `{"type":"webrtc","value":{"type":"offer","sdp":"v=0"}}`
	_, memberID, ok := r.openSealedSignalFrom(sealedSignal(t, pair["clientToken"], offer))
	if !ok || memberID == "" {
		t.Fatalf("member seal: ok=%v id=%q", ok, memberID)
	}
	if !r.bind("session-1", memberID) || r.bind("session-1", "") {
		t.Fatal("session must stay bound to the member")
	}
	r.send(relayEnvelope{SessionID: "session-1", Payload: json.RawMessage(`{"type":"webrtc","value":"a"}`)})
	reply := next()
	if _, ok := (&relayController{identity: deriveIdentity("other")}).openSealedSignal(reply.Payload); ok {
		t.Fatal("reply opened with a foreign key")
	}
	var envelope sealedEnvelope
	_ = json.Unmarshal(reply.Payload, &envelope)
	if _, err := decryptProxyPayload(pair["clientToken"], mustJSON(t, envelope.Value)); err != nil {
		t.Fatal("member cannot open the reply sealed for them")
	}

	// A reload from disk keeps the member.
	reloaded, err := loadMembers(r.members.path)
	if err != nil || len(reloaded.all()) != 1 || reloaded.all()[0].Name != "Mẹ" {
		t.Fatalf("reload = %v %v", reloaded.all(), err)
	}

	status, list, _ := r.edgeAPI(http.MethodGet, membersPath, "")
	if status != http.StatusOK || !strings.Contains(string(list), `"name":"Mẹ"`) || strings.Contains(string(list), pair["clientToken"]) {
		t.Fatalf("list = %d %s", status, list)
	}
	if status, _, _ := r.edgeAPI(http.MethodGet, membersRevokePath+"?id="+memberID, ""); status != http.StatusOK {
		t.Fatalf("revoke = %d", status)
	}
	if resync := next(); resync.Type != membersSyncType || !strings.Contains(string(resync.Payload), `"tokens":[]`) {
		t.Fatalf("resync = %s", resync.Payload)
	}
	if _, _, ok := r.openSealedSignalFrom(sealedSignal(t, pair["clientToken"], offer)); ok {
		t.Fatal("revoked member still opens seals")
	}
	if r.routeMember("session-1") != "" {
		t.Fatal("revoked member's session stays bound")
	}
	if status, _, _ := r.edgeAPI(http.MethodGet, membersRevokePath+"?id="+memberID, ""); status != http.StatusNotFound {
		t.Fatalf("second revoke = %d", status)
	}

	// The used code is gone.
	r.answerShareClaim("req-2", json.RawMessage(`{"id":"`+id+`"}`))
	var refused map[string]string
	_ = json.Unmarshal(next().Payload, &refused)
	if refused["error"] == "" || refused["value"] != "" {
		t.Fatalf("reused code answered %v", refused)
	}
}

func TestLANSealNamesTheMember(t *testing.T) {
	r, _ := capturedRelay(t)
	m, err := r.members.add("Bố", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	uri := "/api/events?limit=1"
	seal := appSeal(t, m.ClientToken, "edge-lan-v1\n"+strconv.FormatInt(time.Now().Unix(), 10)+"\nGET\n"+uri)
	request := httptest.NewRequest(http.MethodGet, uri, nil)
	request.RemoteAddr = "192.168.1.20:5000"
	request.Header.Set("Authorization", "EdgeSealed "+seal)
	if memberID, ok := r.localClient(request); !ok || memberID != m.ID {
		t.Fatalf("local client = %q %v", memberID, ok)
	}
	r.members.revoke(m.ID)
	if _, ok := r.localClient(request); ok {
		t.Fatal("revoked member passes on the LAN")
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
