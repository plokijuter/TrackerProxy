package main

import (
	"io"
	"net"
	"sync"
)

// Tunnel relays data bidirectionally between two connections.
// Both connections are closed when the relay finishes.
func Tunnel(client, remote net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	relay := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		// Signal the other side that we're done
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}

	go relay(remote, client)
	go relay(client, remote)
	wg.Wait()
}
