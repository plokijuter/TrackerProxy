package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"
)

const (
	socks5Ver             = 0x05
	socks5AuthNone        = 0x00
	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03
	socks5AtypIPv4        = 0x01
	socks5AtypDomain      = 0x03
	socks5AtypIPv6        = 0x04
	socks5RepOK           = 0x00
	socks5RepFail         = 0x01
	socks5RepCmdNotSupp   = 0x07
)

// HandleSOCKS5 handles a SOCKS5 connection
func HandleSOCKS5(conn net.Conn, br *bufio.Reader, cfg *Config, engine *InterceptEngine, logger *slog.Logger) {
	defer conn.Close()
	peer := conn.RemoteAddr().String()

	// Auth negotiation
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	ver, err := br.ReadByte()
	if err != nil || ver != socks5Ver {
		logger.Debug("SOCKS5 bad version", "peer", peer, "ver", ver)
		return
	}
	nmethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	// Reply: no auth
	if _, err := conn.Write([]byte{socks5Ver, socks5AuthNone}); err != nil {
		return
	}

	// Request
	reqHeader := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHeader); err != nil {
		return
	}
	cmd := reqHeader[1]
	atyp := reqHeader[3]

	var dstAddr string
	switch atyp {
	case socks5AtypIPv4:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(br, raw); err != nil {
			return
		}
		dstAddr = net.IP(raw).String()
	case socks5AtypDomain:
		dlen, err := br.ReadByte()
		if err != nil {
			return
		}
		raw := make([]byte, dlen)
		if _, err := io.ReadFull(br, raw); err != nil {
			return
		}
		dstAddr = string(raw)
	case socks5AtypIPv6:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(br, raw); err != nil {
			return
		}
		dstAddr = net.IP(raw).String()
	default:
		sendSOCKS5Reply(conn, socks5RepFail, nil, 0)
		return
	}

	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		return
	}
	dstPort := binary.BigEndian.Uint16(portBytes)
	conn.SetDeadline(time.Time{}) // clear deadline

	switch cmd {
	case socks5CmdConnect:
		socks5HandleConnect(conn, br, dstAddr, int(dstPort), peer, cfg, engine, logger)
	case socks5CmdUDPAssociate:
		if cfg.UDP.Enabled {
			socks5HandleUDPAssociate(conn, dstAddr, int(dstPort), cfg, logger)
		} else {
			sendSOCKS5Reply(conn, socks5RepCmdNotSupp, nil, 0)
		}
	default:
		logger.Debug("SOCKS5 unsupported cmd", "cmd", cmd, "peer", peer)
		sendSOCKS5Reply(conn, socks5RepCmdNotSupp, nil, 0)
	}
}

func socks5HandleConnect(conn net.Conn, br *bufio.Reader, dstAddr string, dstPort int,
	clientAddr string, cfg *Config, engine *InterceptEngine, logger *slog.Logger) {

	rules := cfg.Rules
	rule := MatchRule(dstAddr, dstPort, rules)

	willMITM := rule != nil && rule.Action == "mitm" && (dstPort == 443 || dstPort == 8443)
	willDrop := rule != nil && rule.Action == "drop"

	if willDrop {
		sendSOCKS5Reply(conn, socks5RepFail, nil, 0)
		logger.Info("SOCKS5 DROP", "dst", fmt.Sprintf("%s:%d", dstAddr, dstPort))
		return
	}

	// Send SOCKS5 success reply
	sendSOCKS5Reply(conn, socks5RepOK, net.IPv4zero, 0)

	if willMITM {
		logger.Info("SOCKS5 MITM", "dst", fmt.Sprintf("%s:%d", dstAddr, dstPort))
		HandleMITM(conn, dstAddr, dstPort, rule, clientAddr, "socks5", cfg, engine, logger)
		return
	}

	target := fmt.Sprintf("%s:%d", dstAddr, dstPort)

	// For known tracker ports, peek 4 bytes to check for HTTP method prefix.
	// HTTP tracker requests start with "GET /announce..." — route to HTTP2UDP translator.
	// BitTorrent peer connections (even encrypted MSE/PE) won't match a 4-byte HTTP method.
	if cfg.UDP.TrackerTranslate && cfg.IsTrackerPort(dstPort) {
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		first, err := br.Peek(4)
		conn.SetReadDeadline(time.Time{})
		if err != nil {
			logger.Debug("SOCKS5 peek failed", "dst", target, "err", err)
			// Fall through to TCP tunnel on peek failure
		} else {
			prefix := string(first)
			if strings.HasPrefix(prefix, "GET ") || strings.HasPrefix(prefix, "POST") ||
				strings.HasPrefix(prefix, "HEAD") || strings.HasPrefix(prefix, "PUT ") {
				logger.Debug("SOCKS5 HTTP2UDP", "dst", target)
				HTTPToUDPTracker(conn, br, dstAddr, dstPort, logger)
				return
			}
			logger.Debug("SOCKS5 TUNNEL (non-HTTP on tracker port)", "dst", target,
				"first_bytes", fmt.Sprintf("%02x %02x %02x %02x", first[0], first[1], first[2], first[3]))
		}
	}

	// Plain TCP tunnel
	logger.Debug("SOCKS5 TUNNEL", "dst", target)
	remote, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		logger.Debug("TUNNEL failed", "dst", target, "err", err)
		return
	}
	defer remote.Close()

	// If there's buffered data in the reader, write it first
	if br.Buffered() > 0 {
		buffered := make([]byte, br.Buffered())
		n, _ := br.Read(buffered)
		if n > 0 {
			remote.Write(buffered[:n])
		}
	}

	Tunnel(conn, remote)
}

func socks5HandleUDPAssociate(conn net.Conn, clientAddr string, clientPort int,
	cfg *Config, logger *slog.Logger) {
	// Start UDP relay - see udp_relay.go
	UDPRelay(conn, clientAddr, clientPort, cfg, logger)
}

func sendSOCKS5Reply(conn net.Conn, rep byte, bindIP net.IP, bindPort uint16) {
	if bindIP == nil {
		bindIP = net.IPv4zero
	}
	ip4 := bindIP.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero.To4()
	}
	reply := make([]byte, 10)
	reply[0] = socks5Ver
	reply[1] = rep
	reply[2] = 0x00
	reply[3] = socks5AtypIPv4
	copy(reply[4:8], ip4)
	binary.BigEndian.PutUint16(reply[8:10], bindPort)
	conn.Write(reply)
}
