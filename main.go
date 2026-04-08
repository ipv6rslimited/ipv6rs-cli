package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/KarpelesLab/pktkit"
	"github.com/KarpelesLab/pktkit/vclient"
	"github.com/KarpelesLab/pktkit/wg"
)

func main() {
	var (
		serverAddr   string
		serverPubKey string
		privKeyFile  string
		sentinelFQDN string
		clientIP     string
		dnsServer    string
		pingTarget   string
		fetchURL     string
		verbose      bool
		genKey       bool
		keepRunning  bool
	)

	flag.StringVar(&serverAddr, "server", "", "server address (host:port), resolved from -sentinel if empty")
	flag.StringVar(&serverPubKey, "pubkey", "", "server public key (base64 or hex)")
	flag.StringVar(&privKeyFile, "key", "", "path to client private key file (generated if missing)")
	flag.StringVar(&sentinelFQDN, "sentinel", "jp01.wg.shellsnet.com", "sentinel FQDN to resolve server address")
	flag.StringVar(&clientIP, "ip", "", "client IP/prefix to use in tunnel (e.g. 2605:e740:0400::1:1/128)")
	flag.StringVar(&dnsServer, "dns", "8.8.8.8", "DNS server to use through tunnel")
	flag.StringVar(&pingTarget, "ping", "", "ping target IP through tunnel")
	flag.StringVar(&fetchURL, "fetch", "", "fetch URL through tunnel (e.g. https://ipv6.icanhazip.com)")
	flag.BoolVar(&verbose, "v", false, "verbose packet logging")
	flag.BoolVar(&genKey, "genkey", false, "generate a new private key and exit")
	flag.BoolVar(&keepRunning, "keep", false, "keep running after tests (for manual testing)")
	flag.Parse()

	if genKey {
		key, err := wg.GeneratePrivateKey()
		if err != nil {
			log.Fatalf("failed to generate key: %v", err)
		}
		pub := key.PublicKey()
		fmt.Printf("private: %s\n", b64(key[:]))
		fmt.Printf("public:  %s\n", b64(pub[:]))
		fmt.Printf("public (hex): %s\n", hex.EncodeToString(pub[:]))
		return
	}

	if serverPubKey == "" {
		log.Fatal("server public key required (-pubkey)")
	}

	// Parse server public key
	serverKey, err := parseKey(serverPubKey)
	if err != nil {
		log.Fatalf("invalid server public key: %v", err)
	}

	// Load or generate client private key
	clientKey, err := loadOrGenerateKey(privKeyFile)
	if err != nil {
		log.Fatalf("key error: %v", err)
	}
	clientPub := clientKey.PublicKey()
	log.Printf("[init] client public key: %s", b64(clientPub[:]))
	log.Printf("[init] client public key (hex): %s", hex.EncodeToString(clientPub[:]))

	// Resolve server address
	addr, err := resolveServer(serverAddr, sentinelFQDN)
	if err != nil {
		log.Fatalf("failed to resolve server: %v", err)
	}
	log.Printf("[init] server: %s", addr)

	// Listen on random UDP port
	conn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		log.Fatalf("failed to listen UDP: %v", err)
	}
	defer conn.Close()

	// Create WireGuard handler
	handler, err := wg.NewHandler(wg.Config{
		PrivateKey: clientKey,
		Conn:       conn,
	})
	if err != nil {
		log.Fatalf("failed to create WireGuard handler: %v", err)
	}
	handler.AddPeer(serverKey)

	// Create vclient (userspace IP stack)
	vc := vclient.New()
	defer vc.Close()

	// Configure client IP
	if clientIP != "" {
		prefix, err := netip.ParsePrefix(clientIP)
		if err != nil {
			// Try as plain IP
			a, err2 := netip.ParseAddr(clientIP)
			if err2 != nil {
				log.Fatalf("invalid client IP: %v", err)
			}
			if a.Is6() {
				prefix = netip.PrefixFrom(a, 128)
			} else {
				prefix = netip.PrefixFrom(a, 32)
			}
		}
		if err := vc.SetAddr(prefix); err != nil {
			log.Fatalf("failed to set client IP: %v", err)
		}
		log.Printf("[net] client IP: %s", prefix)
	}

	// Configure DNS
	if dnsServer != "" {
		ip := net.ParseIP(dnsServer)
		if ip == nil {
			log.Fatalf("invalid DNS server: %s", dnsServer)
		}
		if ip.To4() != nil {
			vc.SetDNS([]net.IP{ip})
		} else {
			vc.SetDNS6([]net.IP{ip})
		}
		log.Printf("[net] DNS: %s", dnsServer)
	}

	// Create WireGuard server and wire to vclient
	server, err := wg.NewServer(wg.ServerConfig{
		Handler: handler,
		OnPacket: func(data []byte, peerKey wg.NoisePublicKey, h *wg.Handler) {
			if verbose {
				pkt := pktkit.Packet(data)
				log.Printf("[rx] %s → %s (%d bytes, proto %d)", pkt.SrcAddr(), pkt.DstAddr(), len(data), pkt.IPProtocol())
			}
			vc.Send(pktkit.Packet(data))
		},
		OnPeerConnected: func(peerKey wg.NoisePublicKey, h *wg.Handler) {
			log.Printf("[wg] handshake complete with %s", b64(peerKey[:]))
		},
	})
	if err != nil {
		log.Fatalf("failed to create server: %v", err)
	}

	// vclient → WireGuard
	vc.SetHandler(func(pkt pktkit.Packet) error {
		if verbose {
			log.Printf("[tx] %s → %s (%d bytes, proto %d)", pkt.SrcAddr(), pkt.DstAddr(), len(pkt), pkt.IPProtocol())
		}
		return server.Send(pkt, serverKey)
	})

	// Start WireGuard serve loop
	go server.Serve(conn)

	// Initiate handshake
	log.Printf("[wg] initiating handshake...")
	if err := server.Connect(serverKey, addr); err != nil {
		log.Fatalf("failed to connect: %v", err)
	}

	// Wait for handshake
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if handler.HasSession(serverKey) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !handler.HasSession(serverKey) {
		log.Fatal("[wg] handshake timed out")
	}
	log.Printf("[wg] tunnel established")

	// Start keepalive
	go keepaliveLoop(handler, server, conn, serverKey, 25*time.Second)

	// Run tests
	exitCode := 0

	if pingTarget != "" {
		if err := doPing(vc, pingTarget, verbose); err != nil {
			log.Printf("[ping] FAILED: %v", err)
			exitCode = 1
		}
	}

	if fetchURL != "" {
		if err := doFetch(vc, fetchURL); err != nil {
			log.Printf("[fetch] FAILED: %v", err)
			exitCode = 1
		}
	}

	if keepRunning || (pingTarget == "" && fetchURL == "") {
		if pingTarget == "" && fetchURL == "" {
			log.Printf("[ready] tunnel is up — use -ping or -fetch to test, or -keep to stay connected")
			log.Printf("[ready] press Ctrl+C to stop")
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		log.Printf("[shutdown] closing")
	}

	server.Close()
	os.Exit(exitCode)
}

// doPing sends ICMP echo requests through the tunnel and waits for replies.
func doPing(vc *vclient.Client, target string, verbose bool) error {
	targetAddr, err := netip.ParseAddr(target)
	if err != nil {
		// Try DNS resolution through tunnel
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		addrs, err := vc.LookupHost(ctx, target)
		if err != nil {
			return fmt.Errorf("failed to resolve %s: %w", target, err)
		}
		if len(addrs) == 0 {
			return fmt.Errorf("no addresses for %s", target)
		}
		targetAddr, err = netip.ParseAddr(addrs[0])
		if err != nil {
			return fmt.Errorf("invalid resolved address: %w", err)
		}
		log.Printf("[ping] resolved %s → %s", target, targetAddr)
	}

	log.Printf("[ping] pinging %s...", targetAddr)

	// Set up ICMP listener on vclient
	replies := make(chan pktkit.Packet, 4)
	origHandler := getVclientHandler(vc)
	vc.SetHandler(func(pkt pktkit.Packet) error {
		// Check if this is an ICMP echo reply
		if isICMPReply(pkt, targetAddr) {
			cp := make(pktkit.Packet, len(pkt))
			copy(cp, pkt)
			select {
			case replies <- cp:
			default:
			}
			return nil
		}
		if origHandler != nil {
			return origHandler(pkt)
		}
		return nil
	})

	sent := 0
	received := 0

	for i := 0; i < 4; i++ {
		pkt := buildICMPEcho(vc.Addr().Addr(), targetAddr, uint16(i), uint16(os.Getpid()&0xffff))
		start := time.Now()

		if err := vc.Send(pkt); err != nil {
			log.Printf("[ping] send error: %v", err)
			continue
		}
		sent++

		select {
		case <-replies:
			rtt := time.Since(start)
			log.Printf("[ping] reply from %s: seq=%d time=%v", targetAddr, i, rtt.Round(100*time.Microsecond))
			received++
		case <-time.After(3 * time.Second):
			log.Printf("[ping] request timeout: seq=%d", i)
		}
	}

	// Restore original handler
	vc.SetHandler(origHandler)

	log.Printf("[ping] %d/%d packets received", received, sent)
	if received == 0 {
		return fmt.Errorf("no replies received")
	}
	return nil
}

// doFetch downloads a URL through the tunnel using vclient's HTTP client.
func doFetch(vc *vclient.Client, url string) error {
	log.Printf("[fetch] GET %s", url)

	httpClient := vc.HTTPClient()
	httpClient.Timeout = 15 * time.Second

	resp, err := httpClient.Get(url)
	if err != nil {
		return fmt.Errorf("HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	log.Printf("[fetch] HTTP %d (%d bytes)", resp.StatusCode, len(body))
	fmt.Println(strings.TrimSpace(string(body)))

	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// buildICMPEcho creates an ICMP echo request packet.
func buildICMPEcho(src, dst netip.Addr, seq, id uint16) pktkit.Packet {
	if dst.Is6() {
		return buildICMPv6Echo(src, dst, seq, id)
	}
	return buildICMPv4Echo(src, dst, seq, id)
}

func buildICMPv4Echo(src, dst netip.Addr, seq, id uint16) pktkit.Packet {
	// IPv4 header (20 bytes) + ICMP header (8 bytes) + payload (8 bytes)
	pkt := make(pktkit.Packet, 36)

	// IPv4 header
	pkt[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(pkt[2:4], 36) // total length
	pkt[8] = 64   // TTL
	pkt[9] = 1    // protocol: ICMP
	s4 := src.As4()
	d4 := dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])

	// IPv4 header checksum
	putChecksum(pkt[0:20], 10)

	// ICMP echo request
	pkt[20] = 8 // type: echo request
	pkt[21] = 0 // code
	binary.BigEndian.PutUint16(pkt[24:26], id)
	binary.BigEndian.PutUint16(pkt[26:28], seq)

	// Payload: timestamp
	binary.BigEndian.PutUint64(pkt[28:36], uint64(time.Now().UnixNano()))

	// ICMP checksum
	putChecksum(pkt[20:], 22)

	return pkt
}

func buildICMPv6Echo(src, dst netip.Addr, seq, id uint16) pktkit.Packet {
	// IPv6 header (40 bytes) + ICMPv6 header (8 bytes) + payload (8 bytes)
	pkt := make(pktkit.Packet, 56)

	// IPv6 header
	pkt[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(pkt[4:6], 16) // payload length
	pkt[6] = 58 // next header: ICMPv6
	pkt[7] = 64 // hop limit
	s16 := src.As16()
	d16 := dst.As16()
	copy(pkt[8:24], s16[:])
	copy(pkt[24:40], d16[:])

	// ICMPv6 echo request
	pkt[40] = 128 // type: echo request
	pkt[41] = 0   // code
	binary.BigEndian.PutUint16(pkt[44:46], id)
	binary.BigEndian.PutUint16(pkt[46:48], seq)

	// Payload: timestamp
	binary.BigEndian.PutUint64(pkt[48:56], uint64(time.Now().UnixNano()))

	// ICMPv6 checksum (includes pseudo-header)
	putICMPv6Checksum(pkt)

	return pkt
}

func putChecksum(data []byte, offset int) {
	data[offset] = 0
	data[offset+1] = 0
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(data[i])<<8 | uint32(data[i+1])
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	cs := ^uint16(sum)
	data[offset] = byte(cs >> 8)
	data[offset+1] = byte(cs)
}

func putICMPv6Checksum(pkt pktkit.Packet) {
	// Clear checksum field
	pkt[42] = 0
	pkt[43] = 0

	// Pseudo-header: src + dst + length + next header
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
	}
	payloadLen := binary.BigEndian.Uint16(pkt[4:6])
	sum += uint32(payloadLen)
	sum += 58 // ICMPv6

	// ICMPv6 message
	icmp := pkt[40:]
	for i := 0; i < len(icmp)-1; i += 2 {
		sum += uint32(icmp[i])<<8 | uint32(icmp[i+1])
	}
	if len(icmp)%2 == 1 {
		sum += uint32(icmp[len(icmp)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	cs := ^uint16(sum)
	pkt[42] = byte(cs >> 8)
	pkt[43] = byte(cs)
}

func isICMPReply(pkt pktkit.Packet, from netip.Addr) bool {
	if !pkt.IsValid() {
		return false
	}
	src := pkt.SrcAddr()
	if src != from {
		return false
	}
	switch pkt.Version() {
	case 4:
		if pkt.IPProtocol() != 1 { // ICMP
			return false
		}
		if len(pkt) < 21 {
			return false
		}
		return pkt[20] == 0 // type 0 = echo reply
	case 6:
		if pkt.IPProtocol() != 58 { // ICMPv6
			return false
		}
		if len(pkt) < 41 {
			return false
		}
		return pkt[40] == 129 // type 129 = echo reply
	}
	return false
}

// getVclientHandler returns the current handler — we grab it by wrapping.
// Since vclient doesn't expose GetHandler, we just return nil and the
// caller handles it.
func getVclientHandler(vc *vclient.Client) func(pktkit.Packet) error {
	return nil
}

func keepaliveLoop(handler *wg.Handler, server *wg.Server, conn net.PacketConn, serverKey wg.NoisePublicKey, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for range ticker.C {
		if ka, err := handler.GenerateKeepalive(serverKey); err == nil {
			peerAddr := server.PeerAddr(serverKey)
			if peerAddr != nil {
				conn.WriteTo(ka, peerAddr)
			}
		}
	}
}

func resolveServer(serverAddr, sentinelFQDN string) (*net.UDPAddr, error) {
	if serverAddr != "" {
		return net.ResolveUDPAddr("udp", serverAddr)
	}

	log.Printf("[dns] resolving %s...", sentinelFQDN)
	ips, err := net.LookupHost(sentinelFQDN)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve %s: %w", sentinelFQDN, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IPs found for %s", sentinelFQDN)
	}

	ip := ips[0]
	log.Printf("[dns] resolved %s → %s (%d hosts)", sentinelFQDN, ip, len(ips))
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, fmt.Errorf("invalid IP %s: %w", ip, err)
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 51820)), nil
}

func parseKey(s string) (wg.NoisePublicKey, error) {
	var key wg.NoisePublicKey
	var b []byte
	var err error

	b, err = base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		b, err = hex.DecodeString(s)
		if err != nil {
			return key, fmt.Errorf("not valid base64 or hex")
		}
	}
	if len(b) != 32 {
		return key, fmt.Errorf("key must be 32 bytes, got %d", len(b))
	}
	copy(key[:], b)
	return key, nil
}

func loadOrGenerateKey(path string) (wg.NoisePrivateKey, error) {
	if path != "" {
		data, err := os.ReadFile(path)
		if err == nil {
			data = []byte(strings.TrimSpace(string(data)))
			var key wg.NoisePrivateKey
			if err := key.UnmarshalText(data); err == nil {
				return key, nil
			}
			if len(data) == 32 {
				copy(key[:], data)
				return key, nil
			}
			return key, fmt.Errorf("invalid key file format")
		}
		if !os.IsNotExist(err) {
			return wg.NoisePrivateKey{}, err
		}
		key, err := wg.GeneratePrivateKey()
		if err != nil {
			return key, err
		}
		text, _ := key.MarshalText()
		if err := os.WriteFile(path, text, 0600); err != nil {
			log.Printf("[key] warning: could not save to %s: %v", path, err)
		} else {
			log.Printf("[key] generated and saved to %s", path)
		}
		return key, nil
	}

	key, err := wg.GeneratePrivateKey()
	if err != nil {
		return key, err
	}
	log.Printf("[key] using ephemeral key (use -key to persist)")
	return key, nil
}

func b64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}
