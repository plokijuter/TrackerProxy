package main

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"
)

// UDPRelay handles SOCKS5 UDP ASSOCIATE: relays UDP packets between client and remote hosts
func UDPRelay(tcpConn net.Conn, clientAddr string, clientPort int, cfg *Config, logger *slog.Logger) {
	// Create UDP socket
	udpConn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		logger.Error("UDP relay: listen failed", "err", err)
		sendSOCKS5Reply(tcpConn, socks5RepFail, nil, 0)
		return
	}
	defer udpConn.Close()

	bindAddr := udpConn.LocalAddr().(*net.UDPAddr)
	tag := fmt.Sprintf("[UDP:%d]", bindAddr.Port)
	logger.Info(tag+" relay started", "client", fmt.Sprintf("%s:%d", clientAddr, clientPort))

	// Send SOCKS5 reply with bound address (use 127.0.0.1 for localhost clients)
	sendSOCKS5Reply(tcpConn, socks5RepOK, net.IPv4(127, 0, 0, 1), uint16(bindAddr.Port))

	// Client endpoint tracking
	var clientEndpoint *net.UDPAddr
	var clientMu sync.Mutex
	if clientPort != 0 && clientAddr != "0.0.0.0" {
		addr := clientAddr
		if addr == "0.0.0.0" {
			addr = "127.0.0.1"
		}
		clientEndpoint = &net.UDPAddr{IP: net.ParseIP(addr), Port: clientPort}
	}

	// DNS cache (stores *net.UDPAddr for success, time.Time for failures)
	var dnsCache sync.Map

	resolveDNS := func(host string, port int) (*net.UDPAddr, error) {
		key := fmt.Sprintf("%s:%d", host, port)
		if cached, ok := dnsCache.Load(key); ok {
			switch v := cached.(type) {
			case *net.UDPAddr:
				return v, nil
			case time.Time:
				// Negative cache: retry after 10 minutes
				if time.Since(v) < 10*time.Minute {
					return nil, fmt.Errorf("cached DNS failure for %s", host)
				}
				dnsCache.Delete(key)
			}
		}
		addr, err := net.ResolveUDPAddr("udp4", key)
		if err != nil {
			dnsCache.Store(key, time.Now()) // negative cache
			return nil, err
		}
		dnsCache.Store(key, addr)
		return addr, nil
	}

	pktIn := 0
	pktOut := 0

	// Recv goroutine
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65536)
		for {
			udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, remoteAddr, err := udpConn.ReadFrom(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					// Check if TCP control connection is still alive
					tcpConn.SetReadDeadline(time.Now().Add(1 * time.Millisecond))
					_, tcpErr := tcpConn.Read(make([]byte, 1))
					if tcpErr != nil && !isTimeout(tcpErr) {
						logger.Info(tag+" TCP control closed, stopping relay",
							"pkt_in", pktIn, "pkt_out", pktOut)
						return
					}
					continue
				}
				return
			}

			clientMu.Lock()
			ce := clientEndpoint
			clientMu.Unlock()

			udpAddr := remoteAddr.(*net.UDPAddr)

			// If we don't know the client yet, learn from first packet
			if ce == nil {
				clientMu.Lock()
				clientEndpoint = &net.UDPAddr{IP: udpAddr.IP, Port: udpAddr.Port}
				ce = clientEndpoint
				clientMu.Unlock()
				logger.Debug(tag+" learned client endpoint", "addr", ce.String())
			}

			if udpAddr.IP.Equal(ce.IP) && udpAddr.Port == ce.Port {
				// Client -> Remote: parse SOCKS5 UDP header
				pktIn++
				dstAddr, dstPort, payload, err := parseSOCKS5UDP(buf[:n])
				if err != nil {
					logger.Debug(tag+" bad SOCKS5 UDP packet", "err", err)
					continue
				}

				logger.Debug(tag+" relay client->remote",
					"dst", fmt.Sprintf("%s:%d", dstAddr, dstPort), "payload_len", len(payload))

				// Fire-and-forget send
				go func(dstAddr string, dstPort int, payload []byte) {
					target, err := resolveDNS(dstAddr, dstPort)
					if err != nil {
						logger.Debug(tag+" DNS failed", "host", dstAddr, "err", err)
						return
					}
					udpConn.WriteTo(payload, target)
					pktOut++
				}(dstAddr, dstPort, append([]byte{}, payload...))

			} else {
				// Remote -> Client: wrap in SOCKS5 UDP header
				logger.Debug(tag+" relay remote->client",
					"from", udpAddr.String(), "payload_len", n)
				header := makeSOCKS5UDPHeader(udpAddr.IP, udpAddr.Port)
				packet := append(header, buf[:n]...)
				udpConn.WriteTo(packet, ce)
			}
		}
	}()

	// Wait for TCP control connection to close or recv goroutine to exit
	select {
	case <-done:
	}

	logger.Info(tag+" relay stopped", "pkt_in", pktIn, "pkt_out", pktOut)
}

// parseSOCKS5UDP parses a SOCKS5 UDP request header
// Format: RSV(2) FRAG(1) ATYP(1) DST.ADDR(var) DST.PORT(2) DATA(var)
func parseSOCKS5UDP(data []byte) (string, int, []byte, error) {
	if len(data) < 4 {
		return "", 0, nil, fmt.Errorf("too short")
	}
	frag := data[2]
	if frag != 0 {
		return "", 0, nil, fmt.Errorf("fragmentation not supported")
	}
	atyp := data[3]

	var addr string
	var offset int

	switch atyp {
	case socks5AtypIPv4:
		if len(data) < 10 {
			return "", 0, nil, fmt.Errorf("too short for IPv4")
		}
		addr = net.IP(data[4:8]).String()
		offset = 8
	case socks5AtypDomain:
		if len(data) < 5 {
			return "", 0, nil, fmt.Errorf("too short for domain")
		}
		dlen := int(data[4])
		if len(data) < 5+dlen+2 {
			return "", 0, nil, fmt.Errorf("too short for domain name")
		}
		addr = string(data[5 : 5+dlen])
		offset = 5 + dlen
	case socks5AtypIPv6:
		if len(data) < 22 {
			return "", 0, nil, fmt.Errorf("too short for IPv6")
		}
		addr = net.IP(data[4:20]).String()
		offset = 20
	default:
		return "", 0, nil, fmt.Errorf("unknown ATYP: %d", atyp)
	}

	if len(data) < offset+2 {
		return "", 0, nil, fmt.Errorf("too short for port")
	}
	port := int(binary.BigEndian.Uint16(data[offset : offset+2]))
	payload := data[offset+2:]

	return addr, port, payload, nil
}

// makeSOCKS5UDPHeader creates a SOCKS5 UDP response header
func makeSOCKS5UDPHeader(ip net.IP, port int) []byte {
	ip4 := ip.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero.To4()
	}
	header := make([]byte, 10)
	// RSV = 0, FRAG = 0
	header[3] = socks5AtypIPv4
	copy(header[4:8], ip4)
	binary.BigEndian.PutUint16(header[8:10], uint16(port))
	return header
}

func isTimeout(err error) bool {
	if ne, ok := err.(net.Error); ok {
		return ne.Timeout()
	}
	return false
}
