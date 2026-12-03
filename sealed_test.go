package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// appSeal is what the iOS app sends: base64 RawStd of nonce||ciphertext.
func appSeal(t *testing.T, clientToken, plain string) string {
	t.Helper()
	sealed, err := encryptProxyBytes(clientToken, []byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawStdEncoding.EncodeToString(sealed)
}

func sealedSignal(t *testing.T, clientToken, plain string) json.RawMessage {
	t.Helper()
	raw, _ := json.Marshal(sealedEnvelope{Type: sealedSignalType, Value: appSeal(t, clientToken, plain)})
	return raw
}

func TestRelaySignalsMustBeSealedWithTheClientKey(t *testing.T) {
	identity := deriveIdentity("root")
	r := newRelayController("", "", identity, &streamManager{})
	offer := `{"type":"webrtc","value":{"type":"offer","sdp":"v=0"}}`

	plain, ok := r.openSealedSignal(sealedSignal(t, identity.ClientToken, offer))
	if !ok || string(plain) != offer {
		t.Fatalf("sealed offer = %q ok=%v", plain, ok)
	}
	for name, payload := range map[string]json.RawMessage{
		// What a RelayToken holder (or the relay itself) can produce.
		"plaintext":     json.RawMessage(offer),
		"other key":     sealedSignal(t, deriveIdentity("other").ClientToken, offer),
		"proxy request": sealedSignal(t, identity.ClientToken, `{"method":"GET","path":"/api/events"}`),
		"garbage":       json.RawMessage(`{"type":"edge/sealed","value":"!!"}`),
	} {
		if _, ok := r.openSealedSignal(payload); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRelaySendSealsSessionSignalsOnly(t *testing.T) {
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
	r := newRelayController("", "", identity, &streamManager{})
	r.conn = conn

	answer := `{"type":"webrtc","value":{"type":"answer","sdp":"a=0"}}`
	r.send(relayEnvelope{SessionID: "one", Payload: json.RawMessage(answer)})
	var message relayEnvelope
	if err := json.Unmarshal(<-received, &message); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(message.Payload), "a=0") {
		t.Fatalf("SDP left the Edge in plaintext: %s", message.Payload)
	}
	if plain, ok := r.openSealedSignal(message.Payload); !ok || string(plain) != answer {
		t.Fatalf("app could not open the answer: %q ok=%v", plain, ok)
	}

	// Typed envelopes (proxy) already carry their own encryption.
	r.send(relayEnvelope{Type: "proxy/message", SessionID: "c", Payload: json.RawMessage(`"x"`)})
	if raw := <-received; !strings.Contains(string(raw), `"payload":"x"`) {
		t.Fatalf("proxy envelope changed: %s", raw)
	}
}

func TestLocalClientAcceptsSealedAuthorization(t *testing.T) {
	identity := deriveIdentity("root")
	r := newRelayController("", "", identity, &streamManager{})
	const uri = "/webrtc/progressive?src=front"
	header := func(token, method, path string, issued time.Time) string {
		plain := lanSealContext + "\n" + strconv.FormatInt(issued.Unix(), 10) + "\n" + method + "\n" + path
		return "EdgeSealed " + appSeal(t, token, plain)
	}
	request := func(authorization, remote string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, uri, nil)
		req.RemoteAddr = remote
		req.Header.Set("Authorization", authorization)
		return req
	}
	now := time.Now()
	const lan = "192.168.1.5:5000"

	if !r.authorizeLocalClient(request(header(identity.ClientToken, "GET", uri, now), lan)) {
		t.Fatal("valid seal rejected")
	}
	for name, req := range map[string]*http.Request{
		"other path":  request(header(identity.ClientToken, "GET", "/api/events", now), lan),
		"other verb":  request(header(identity.ClientToken, "POST", uri, now), lan),
		"expired":     request(header(identity.ClientToken, "GET", uri, now.Add(-2*time.Minute)), lan),
		"future":      request(header(identity.ClientToken, "GET", uri, now.Add(2*time.Minute)), lan),
		"other key":   request(header(deriveIdentity("other").ClientToken, "GET", uri, now), lan),
		"public addr": request(header(identity.ClientToken, "GET", uri, now), "203.0.113.9:5000"),
		"garbage":     request("EdgeSealed !!", lan),
	} {
		if r.authorizeLocalClient(req) {
			t.Errorf("%s accepted", name)
		}
	}
	if !r.authorizeLocalClient(request("Bearer "+identity.ClientToken, lan)) {
		t.Fatal("Bearer must keep working for older clients")
	}
}
