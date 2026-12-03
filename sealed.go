package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Both seals reuse the proxy AEAD (key = SHA256(proxyTokenContext+ClientToken)),
// which the relay never learns: it only ever holds the RelayToken.

// sealedSignalType wraps every live-view signal on the relay path. Without it
// the RelayToken alone opened a live view, and the relay could rewrite the
// DTLS fingerprints in plaintext SDP to sit in the middle of the media.
const sealedSignalType = "edge/sealed"

// lanSealContext prefixes the LAN Authorization seal; proxy requests are JSON
// and signals carry a "type", so no sealed message of one kind parses as another.
const lanSealContext = "edge-lan-v1"

// lanSealWindow bounds replays of a sniffed LAN header, like proxy issuedAt.
const lanSealWindow = 60 * time.Second

type sealedEnvelope struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (r *relayController) sealBytes(plain []byte) (string, error) {
	sealed, err := r.encryptProxyBytes(plain)
	if err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func (r *relayController) openBytes(encoded string) ([]byte, bool) {
	raw, err := json.Marshal(encoded)
	if err != nil {
		return nil, false
	}
	plain, err := r.decryptProxyPayload(raw)
	return plain, err == nil
}

// sealSignal turns an app-bound signal payload into an edge/sealed envelope.
func (r *relayController) sealSignal(payload json.RawMessage) (json.RawMessage, bool) {
	value, err := r.sealBytes(payload)
	if err != nil {
		return nil, false
	}
	sealed, err := json.Marshal(sealedEnvelope{Type: sealedSignalType, Value: value})
	return sealed, err == nil
}

// openSealedSignal accepts only edge/sealed envelopes whose plaintext is a
// signal object with a type (never a proxy request).
func (r *relayController) openSealedSignal(payload json.RawMessage) (json.RawMessage, bool) {
	var envelope sealedEnvelope
	if json.Unmarshal(payload, &envelope) != nil || envelope.Type != sealedSignalType {
		return nil, false
	}
	plain, ok := r.openBytes(envelope.Value)
	if !ok {
		return nil, false
	}
	var probe struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(plain, &probe) != nil || probe.Type == "" {
		return nil, false
	}
	return plain, true
}

// validLANSeal checks `Authorization: EdgeSealed <seal("edge-lan-v1\n<unix>\n<METHOD>\n<URI>")>`.
// The app never sends the ClientToken itself, so a foreign Wi-Fi host sitting
// on the Edge's address learns nothing reusable.
func (r *relayController) validLANSeal(encoded string, request *http.Request) bool {
	plain, ok := r.openBytes(strings.TrimRight(strings.TrimSpace(encoded), "="))
	if !ok {
		return false
	}
	parts := strings.SplitN(string(plain), "\n", 4)
	if len(parts) != 4 || parts[0] != lanSealContext || parts[2] != request.Method {
		return false
	}
	issued, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return false
	}
	age := time.Since(time.Unix(issued, 0))
	if age > lanSealWindow || age < -lanSealWindow {
		return false
	}
	return parts[3] == request.RequestURI || parts[3] == request.URL.RequestURI()
}
