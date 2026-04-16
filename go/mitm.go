package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// HandleMITM performs MITM TLS interception on a connection
func HandleMITM(clientConn net.Conn, domain string, port int, rule *Rule,
	clientAddr, protocol string, cfg *Config, engine *InterceptEngine, logger *slog.Logger) {

	// Generate TLS certificate for this domain
	cert, err := GenerateCert(domain, cfg.CertCacheDir)
	if err != nil {
		logger.Error("MITM cert generation failed", "domain", domain, "err", err)
		return
	}

	// TLS handshake with client (server-side)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
	}
	tlsConn := tls.Server(clientConn, tlsConfig)
	tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		logger.Debug("MITM TLS handshake failed", "domain", domain, "err", err)
		return
	}
	tlsConn.SetDeadline(time.Time{})
	defer tlsConn.Close()

	// Determine TLS profile for outbound
	profileName := "chrome_auto"
	if rule != nil && rule.TLSProfile != "" {
		profileName = rule.TLSProfile
	}

	reader := bufio.NewReader(tlsConn)

	// Loop: handle keep-alive connections
	for {
		tlsConn.SetDeadline(time.Now().Add(60 * time.Second))
		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				logger.Debug("MITM read request error", "domain", domain, "err", err)
			}
			return
		}
		tlsConn.SetDeadline(time.Time{})

		// Build full URL
		fullURL := fmt.Sprintf("https://%s%s", domain, req.URL.RequestURI())

		// Read body
		var body []byte
		if req.Body != nil {
			body, _ = io.ReadAll(io.LimitReader(req.Body, 1024*1024))
			req.Body.Close()
		}

		// Apply rule headers
		if rule != nil {
			for k, v := range rule.InjectHeaders {
				req.Header.Set(k, v)
			}
			for _, k := range rule.RemoveHeaders {
				req.Header.Del(k)
			}
		}

		// Create exchange
		ex := engine.CreateExchange(clientAddr, protocol, domain, req.Method, fullURL, req.Header, body)

		// Apply auto rules
		engine.ApplyAutoRules(ex)

		// Check interception
		if engine.ShouldIntercept(ex) {
			action, _ := engine.WaitForAction(ex.ID, cfg.InterceptTimeout())
			if action.Type == "drop" {
				engine.DropExchange(ex.ID)
				writeHTTPError(tlsConn, 503, "Dropped by proxy")
				continue
			}
			if action.Modifications != nil {
				applyModifications(ex, action.Modifications)
				if action.Modifications.URL != "" {
					fullURL = action.Modifications.URL
				}
			}
		}

		// Forward request
		start := time.Now()
		respStatus, respHeaders, respBody, err := forwardRequest(
			ex.Method, fullURL, ex.RequestHeaders, body, profileName)

		if err != nil {
			logger.Debug("MITM forward error", "domain", domain, "url", fullURL, "err", err)
			engine.CompleteExchange(ex.ID, 0, nil, nil, time.Since(start), err.Error())
			writeHTTPError(tlsConn, 502, "Forward failed: "+err.Error())
			continue
		}

		engine.CompleteExchange(ex.ID, respStatus, respHeaders, respBody, time.Since(start), "")

		if rule != nil && rule.Log {
			domainLogger := GetDomainLogger(domain, cfg.LogDir)
			domainLogger.Info("MITM",
				"method", ex.Method,
				"url", fullURL,
				"status", respStatus,
				"duration_ms", time.Since(start).Milliseconds(),
				"resp_size", len(respBody),
			)
		}

		// Send response back to client
		writeHTTPResponse(tlsConn, respStatus, respHeaders, respBody)

		// Check Connection: close
		if req.Close || strings.EqualFold(req.Header.Get("Connection"), "close") {
			return
		}
	}
}

// forwardRequest sends an HTTP request using uTLS and returns the response
func forwardRequest(method, url string, headers http.Header, body []byte,
	profileName string) (int, http.Header, []byte, error) {

	client := GetHTTPClient(profileName)

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = strings.NewReader(string(body))
	}

	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("create request: %w", err)
	}
	req.Header = headers.Clone()
	cleanProxyHeaders(req.Header)

	// Remove hop-by-hop headers
	req.Header.Del("Host")

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("do request: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("read response: %w", err)
	}

	return resp.StatusCode, resp.Header, respBody, nil
}

func writeHTTPResponse(conn net.Conn, status int, headers http.Header, body []byte) {
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Unknown"
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "HTTP/1.1 %d %s\r\n", status, statusText)
	for key, vals := range headers {
		lk := strings.ToLower(key)
		// Skip hop-by-hop and encoding headers
		if lk == "transfer-encoding" || lk == "connection" || lk == "keep-alive" {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&sb, "%s: %s\r\n", key, v)
		}
	}
	// Override content-length
	fmt.Fprintf(&sb, "Content-Length: %d\r\n", len(body))
	fmt.Fprintf(&sb, "Connection: keep-alive\r\n")
	sb.WriteString("\r\n")

	conn.Write([]byte(sb.String()))
	if len(body) > 0 {
		conn.Write(body)
	}
}

func writeHTTPError(conn net.Conn, status int, msg string) {
	body := []byte(msg)
	writeHTTPResponse(conn, status, http.Header{
		"Content-Type": {"text/plain"},
	}, body)
}
