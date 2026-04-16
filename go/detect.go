package main

import (
	"bufio"
	"fmt"
	"net"
)

// DetectProtocol peeks at the first byte of a connection to determine
// whether it's SOCKS5 (0x05) or HTTP (ASCII uppercase letter).
// Returns the protocol name and a *bufio.Reader that still contains the peeked byte.
func DetectProtocol(conn net.Conn) (string, *bufio.Reader, error) {
	br := bufio.NewReaderSize(conn, 4096)
	first, err := br.Peek(1)
	if err != nil {
		return "", nil, fmt.Errorf("peek: %w", err)
	}
	switch {
	case first[0] == 0x05:
		return "socks5", br, nil
	case first[0] >= 'A' && first[0] <= 'Z':
		return "http", br, nil
	default:
		return "", nil, fmt.Errorf("unknown protocol byte: 0x%02x", first[0])
	}
}
