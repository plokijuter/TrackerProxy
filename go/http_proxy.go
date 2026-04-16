package main

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// HandleHTTP handles an HTTP proxy connection (CONNECT or plain HTTP)
func HandleHTTP(conn net.Conn, br *bufio.Reader, cfg *Config, engine *InterceptEngine, logger *slog.Logger) {
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(30 * time.Second))

	// Read the first request line
	req, err := http.ReadRequest(br)
	if err != nil {
		logger.Debug("HTTP read error", "peer", conn.RemoteAddr(), "err", err)
		return
	}
	conn.SetDeadline(time.Time{})

	if req.Method == "CONNECT" {
		httpHandleConnect(conn, req, cfg, engine, logger)
	} else {
		httpHandlePlain(conn, req, cfg, engine, logger)
	}
}

func httpHandleConnect(conn net.Conn, req *http.Request, cfg *Config, engine *InterceptEngine, logger *slog.Logger) {
	host, portStr, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = req.Host
		portStr = "443"
	}
	port := 443
	fmt.Sscanf(portStr, "%d", &port)

	clientAddr := conn.RemoteAddr().String()
	rule := MatchRule(host, port, cfg.Rules)

	willMITM := rule != nil && rule.Action == "mitm"
	willDrop := rule != nil && rule.Action == "drop"

	if willDrop {
		conn.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
		logger.Info("HTTP DROP", "dst", req.Host)
		return
	}

	// Send 200 Connection Established
	conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	if willMITM {
		logger.Info("HTTP MITM", "dst", req.Host)
		HandleMITM(conn, host, port, rule, clientAddr, "http-connect", cfg, engine, logger)
		return
	}

	// Plain tunnel
	logger.Debug("HTTP TUNNEL", "dst", req.Host)
	remote, err := net.DialTimeout("tcp", req.Host, 10*time.Second)
	if err != nil {
		logger.Debug("TUNNEL failed", "dst", req.Host, "err", err)
		return
	}
	defer remote.Close()

	Tunnel(conn, remote)
}

func httpHandlePlain(conn net.Conn, req *http.Request, cfg *Config, engine *InterceptEngine, logger *slog.Logger) {
	clientAddr := conn.RemoteAddr().String()

	// Determine target from URL
	targetURL := req.URL.String()
	if !strings.HasPrefix(targetURL, "http") {
		targetURL = "http://" + req.Host + req.URL.RequestURI()
	}

	host := req.URL.Hostname()
	if host == "" {
		host = req.Host
	}
	port := 80
	if req.URL.Port() != "" {
		fmt.Sscanf(req.URL.Port(), "%d", &port)
	}

	logger.Debug("HTTP PLAIN", "method", req.Method, "url", targetURL)

	rule := MatchRule(host, port, cfg.Rules)

	// Read body
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(req.Body, 1024*1024))
		req.Body.Close()
	}

	// Create exchange
	ex := engine.CreateExchange(clientAddr, "http", host, req.Method, targetURL, req.Header, body)

	// Apply auto rules
	engine.ApplyAutoRules(ex)

	// Check interception
	if engine.ShouldIntercept(ex) {
		action, _ := engine.WaitForAction(ex.ID, cfg.InterceptTimeout())
		if action.Type == "drop" {
			engine.DropExchange(ex.ID)
			conn.Write([]byte("HTTP/1.1 503 Dropped by proxy\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		if action.Modifications != nil {
			applyModifications(ex, action.Modifications)
		}
	}

	// Forward request
	start := time.Now()
	profileName := "chrome_auto"
	if rule != nil && rule.TLSProfile != "" {
		profileName = rule.TLSProfile
	}

	client := GetHTTPClient(profileName)
	outReq, err := http.NewRequest(ex.Method, targetURL, nil)
	if err != nil {
		engine.CompleteExchange(ex.ID, 0, nil, nil, time.Since(start), err.Error())
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	outReq.Header = ex.RequestHeaders.Clone()
	cleanProxyHeaders(outReq.Header)

	resp, err := client.Do(outReq)
	if err != nil {
		engine.CompleteExchange(ex.ID, 0, nil, nil, time.Since(start), err.Error())
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	engine.CompleteExchange(ex.ID, resp.StatusCode, resp.Header, respBody, time.Since(start), "")

	// Send response to client
	resp.Body = io.NopCloser(strings.NewReader(string(respBody)))
	resp.Write(conn)
}

func cleanProxyHeaders(h http.Header) {
	for _, key := range []string{
		"Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailers", "Transfer-Encoding", "Connection",
	} {
		h.Del(key)
	}
}

func applyModifications(ex *Exchange, mods *Modifications) {
	if mods.URL != "" {
		ex.URL = mods.URL
	}
	for k, v := range mods.Headers {
		ex.RequestHeaders.Set(k, v)
	}
	ex.Modified = true
}
