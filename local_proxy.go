package main

import (
	"io"
	"net/http"
)

// LAN clients reach Frigate's API only through the edge: port 5000 is published
// on the Frigate host's loopback and the app has no Frigate credential (edge
// keeps the JWT). This mirrors the relay proxy for LAN, with the same allowlist
// and the same client token the app already uses for LAN live view (issue #9).
var localProxyHeaders = []string{"Accept", "Content-Type", "Range", "If-None-Match", "If-Modified-Since"}

func (r *relayController) serveLocalProxy(w http.ResponseWriter, request *http.Request) {
	memberID, authorized := r.localClient(request)
	if !authorized {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	target := request.URL.RequestURI()
	if status, body, ok := r.edgeAPI(request.Method, target, memberID); ok {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}
	if !validProxyPath(target) {
		http.NotFound(w, request)
		return
	}
	// Read-only, like the relay proxy: port 5000 trusts every caller.
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	upstream, err := http.NewRequestWithContext(
		request.Context(), request.Method, r.manager.cfg.frigateURL+target, nil)
	if err != nil {
		http.Error(w, "bad proxy target", http.StatusBadRequest)
		return
	}
	for _, name := range localProxyHeaders {
		if value := request.Header.Get(name); value != "" {
			upstream.Header.Set(name, value)
		}
	}
	response, err := r.manager.client.Do(upstream)
	if err != nil {
		http.Error(w, "frigate unavailable", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	for _, name := range []string{
		"Content-Type", "Content-Length", "Content-Range", "Accept-Ranges", "ETag",
	} {
		if value := response.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}
