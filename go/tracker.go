package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const bep15Magic = 0x41727101980

// Global DNS failure cache to suppress repeated warnings
var dnsFailCache sync.Map

// HTTPToUDPTracker translates HTTP tracker announce requests (BEP 3)
// into UDP tracker protocol (BEP 15) and returns bencoded responses.
func HTTPToUDPTracker(clientConn net.Conn, br *bufio.Reader, remoteHost string, remotePort int, logger *slog.Logger) {
	defer clientConn.Close()

	tag := fmt.Sprintf("[HTTP2UDP:%s:%d]", remoteHost, remotePort)

	// Read HTTP request
	clientConn.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(br)
	if err != nil {
		logger.Debug(tag+" read request error", "err", err)
		return
	}
	clientConn.SetDeadline(time.Time{})

	path := req.URL.Path
	if !strings.Contains(path, "announce") {
		logger.Warn(tag+" not an announce request", "path", path)
		sendTrackerError(clientConn, "not an announce endpoint")
		return
	}

	// Parse query parameters from raw query to preserve binary info_hash
	rawQuery := req.URL.RawQuery
	infoHash, err := extractInfoHash(rawQuery)
	if err != nil || len(infoHash) != 20 {
		logger.Warn(tag+" bad info_hash", "len", len(infoHash), "err", err)
		sendTrackerError(clientConn, "invalid info_hash")
		return
	}

	params := req.URL.Query()
	peerID := getByteParam(rawQuery, "peer_id", 20)
	if len(peerID) != 20 {
		peerID = make([]byte, 20)
		copy(peerID, "-TP0001-000000000000")
	}

	port := getIntParam(params, "port", 6881)
	uploaded := getInt64Param(params, "uploaded", 0)
	downloaded := getInt64Param(params, "downloaded", 0)
	left := getInt64Param(params, "left", 0)
	numwant := getIntParam(params, "numwant", 200)
	compact := getIntParam(params, "compact", 1)

	eventStr := params.Get("event")
	event := 0
	switch eventStr {
	case "started":
		event = 2
	case "completed":
		event = 1
	case "stopped":
		event = 3
	}

	// Resolve remote host (force IPv4 — most setups don't have working IPv6)
	target, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", remoteHost, remotePort))
	if err != nil {
		// Only log once per host via global negative cache
		cacheKey := fmt.Sprintf("%s:%d", remoteHost, remotePort)
		if _, already := dnsFailCache.Load(cacheKey); !already {
			logger.Warn(tag+" DNS failed (will suppress repeats for 10min)", "err", err)
			dnsFailCache.Store(cacheKey, time.Now())
		} else if cached, ok := dnsFailCache.Load(cacheKey); ok {
			if t, ok := cached.(time.Time); ok && time.Since(t) > 10*time.Minute {
				dnsFailCache.Delete(cacheKey) // allow retry
			}
		}
		sendTrackerError(clientConn, "DNS resolution failed")
		return
	}

	// Create UDP socket
	udpConn, err := net.DialUDP("udp", nil, target)
	if err != nil {
		logger.Warn(tag+" UDP dial failed", "err", err)
		sendTrackerError(clientConn, "UDP connect failed")
		return
	}
	defer udpConn.Close()
	udpConn.SetDeadline(time.Now().Add(8 * time.Second))

	// BEP 15: Connect
	txnID := rand.Uint32()
	connectPkt := make([]byte, 16)
	binary.BigEndian.PutUint64(connectPkt[0:8], bep15Magic)
	binary.BigEndian.PutUint32(connectPkt[8:12], 0) // action=connect
	binary.BigEndian.PutUint32(connectPkt[12:16], txnID)

	if _, err := udpConn.Write(connectPkt); err != nil {
		logger.Warn(tag+" connect send failed", "err", err)
		sendTrackerError(clientConn, "UDP send failed")
		return
	}

	resp := make([]byte, 2048)
	n, err := udpConn.Read(resp)
	if err != nil {
		logger.Debug(tag+" connect timeout", "err", err)
		sendTrackerError(clientConn, "tracker connect timeout")
		return
	}
	if n < 16 {
		sendTrackerError(clientConn, "connect response too short")
		return
	}

	respAction := binary.BigEndian.Uint32(resp[0:4])
	respTxn := binary.BigEndian.Uint32(resp[4:8])
	connID := binary.BigEndian.Uint64(resp[8:16])

	if respAction != 0 || respTxn != txnID {
		sendTrackerError(clientConn, "connect response mismatch")
		return
	}

	// BEP 15: Announce
	txnID2 := rand.Uint32()
	announce := make([]byte, 98)
	binary.BigEndian.PutUint64(announce[0:8], connID)
	binary.BigEndian.PutUint32(announce[8:12], 1) // action=announce
	binary.BigEndian.PutUint32(announce[12:16], txnID2)
	copy(announce[16:36], infoHash)
	copy(announce[36:56], peerID)
	binary.BigEndian.PutUint64(announce[56:64], uint64(downloaded))
	binary.BigEndian.PutUint64(announce[64:72], uint64(left))
	binary.BigEndian.PutUint64(announce[72:80], uint64(uploaded))
	binary.BigEndian.PutUint32(announce[80:84], uint32(event))
	binary.BigEndian.PutUint32(announce[84:88], 0) // IP (default)
	binary.BigEndian.PutUint32(announce[88:92], rand.Uint32()) // key
	binary.BigEndian.PutUint32(announce[92:96], uint32(numwant))
	binary.BigEndian.PutUint16(announce[96:98], uint16(port))

	if _, err := udpConn.Write(announce); err != nil {
		sendTrackerError(clientConn, "announce send failed")
		return
	}

	resp2 := make([]byte, 65536)
	n2, err := udpConn.Read(resp2)
	if err != nil {
		logger.Debug(tag+" announce timeout", "err", err)
		sendTrackerError(clientConn, "tracker announce timeout")
		return
	}
	if n2 < 20 {
		sendTrackerError(clientConn, "announce response too short")
		return
	}

	a2 := binary.BigEndian.Uint32(resp2[0:4])
	t2 := binary.BigEndian.Uint32(resp2[4:8])

	if a2 == 3 { // Error
		errMsg := string(resp2[8:n2])
		sendTrackerError(clientConn, errMsg)
		return
	}

	if a2 != 1 || t2 != txnID2 {
		sendTrackerError(clientConn, "announce response mismatch")
		return
	}

	interval := binary.BigEndian.Uint32(resp2[8:12])
	leechers := binary.BigEndian.Uint32(resp2[12:16])
	seeders := binary.BigEndian.Uint32(resp2[16:20])

	// Parse peer list (6 bytes each: 4 IP + 2 port)
	peerData := resp2[20:n2]
	numPeers := len(peerData) / 6

	logger.Debug(tag+" announce OK",
		"interval", interval, "seeders", seeders, "leechers", leechers, "peers", numPeers)

	// Build bencoded response
	var body string
	if compact == 1 {
		// Compact format: peers is a binary string
		body = fmt.Sprintf("d8:completei%de10:incompletei%de8:intervali%de5:peers%d:%se",
			seeders, leechers, interval, len(peerData), string(peerData))
	} else {
		// Non-compact: peers is a list of dicts
		var peerList strings.Builder
		peerList.WriteString("l")
		for i := 0; i < numPeers; i++ {
			offset := i * 6
			ip := net.IP(peerData[offset : offset+4]).String()
			pport := binary.BigEndian.Uint16(peerData[offset+4 : offset+6])
			peerList.WriteString(fmt.Sprintf("d2:ip%d:%s4:porti%dee", len(ip), ip, pport))
		}
		peerList.WriteString("e")
		body = fmt.Sprintf("d8:completei%de10:incompletei%de8:intervali%de5:peers%se",
			seeders, leechers, interval, peerList.String())
	}

	// Send HTTP response
	httpResp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
	clientConn.Write([]byte(httpResp))
}

func sendTrackerError(conn net.Conn, msg string) {
	body := fmt.Sprintf("d14:failure reason%d:%se", len(msg), msg)
	httpResp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
	conn.Write([]byte(httpResp))
}

// extractInfoHash extracts the raw binary info_hash from the raw query string
func extractInfoHash(rawQuery string) ([]byte, error) {
	parts := strings.Split(rawQuery, "&")
	for _, part := range parts {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) == 2 && kv[0] == "info_hash" {
			return percentDecodeBytes(kv[1])
		}
	}
	return nil, fmt.Errorf("info_hash not found")
}

// percentDecodeBytes decodes percent-encoded bytes without UTF-8 interpretation
func percentDecodeBytes(s string) ([]byte, error) {
	var result []byte
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			high := unhex(s[i+1])
			low := unhex(s[i+2])
			if high >= 0 && low >= 0 {
				result = append(result, byte(high<<4|low))
				i += 3
				continue
			}
		}
		result = append(result, s[i])
		i++
	}
	return result, nil
}

func unhex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c && c <= 'f':
		return int(c - 'a' + 10)
	case 'A' <= c && c <= 'F':
		return int(c - 'A' + 10)
	}
	return -1
}

func getByteParam(rawQuery, name string, expectedLen int) []byte {
	parts := strings.Split(rawQuery, "&")
	for _, part := range parts {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) == 2 && kv[0] == name {
			decoded, _ := percentDecodeBytes(kv[1])
			return decoded
		}
	}
	return nil
}

func getIntParam(params url.Values, name string, def int) int {
	s := params.Get(name)
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}

func getInt64Param(params url.Values, name string, def int64) int64 {
	s := params.Get(name)
	if s == "" {
		return def
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return def
	}
	return v
}

// Ensure we don't import unused packages
var _ = io.Discard
