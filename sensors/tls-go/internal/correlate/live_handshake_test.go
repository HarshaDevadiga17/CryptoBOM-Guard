package correlate

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type recordedConn struct {
	net.Conn
	mu     *sync.Mutex
	chunks *[]wireChunk
	isC2S  bool
}

type wireChunk struct {
	isC2S bool
	data  []byte
}

func (c *recordedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		cp := make([]byte, n)
		copy(cp, p[:n])
		c.mu.Lock()
		*c.chunks = append(*c.chunks, wireChunk{isC2S: c.isC2S, data: cp})
		c.mu.Unlock()
	}
	return n, err
}

func buildPCAPFromChunks(t *testing.T, chunks []wireChunk) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	w := pcapgo.NewWriter(&buf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("write pcap header: %v", err)
	}

	clientIP := net.ParseIP("127.0.0.10").To4()
	serverIP := net.ParseIP("127.0.0.20").To4()
	cPort, sPort := uint16(51234), uint16(8443)
	cSeq, sSeq := uint32(100), uint32(200)
	ts := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

	emit := func(srcIP, dstIP net.IP, sp, dp uint16, seq, ack uint32, syn, ackFlag, fin bool, payload []byte) {
		eth := &layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
			DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
			EthernetType: layers.EthernetTypeIPv4,
		}
		ip4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: srcIP, DstIP: dstIP}
		tcp := &layers.TCP{SrcPort: layers.TCPPort(sp), DstPort: layers.TCPPort(dp), Seq: seq, Ack: ack, SYN: syn, ACK: ackFlag, FIN: fin, Window: 65535}
		if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
			t.Fatalf("checksum layer: %v", err)
		}
		sb := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(sb, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip4, tcp, gopacket.Payload(payload)); err != nil {
			t.Fatalf("serialize packet: %v", err)
		}
		pkt := sb.Bytes()
		ts = ts.Add(time.Millisecond)
		if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(pkt), Length: len(pkt)}, pkt); err != nil {
			t.Fatalf("write packet: %v", err)
		}
	}

	emit(clientIP, serverIP, cPort, sPort, cSeq, 0, true, false, false, nil)
	cSeq++
	emit(serverIP, clientIP, sPort, cPort, sSeq, cSeq, true, true, false, nil)
	sSeq++
	emit(clientIP, serverIP, cPort, sPort, cSeq, sSeq, false, true, false, nil)

	for _, ch := range chunks {
		for off := 0; off < len(ch.data); off += 1200 {
			end := off + 1200
			if end > len(ch.data) {
				end = len(ch.data)
			}
			part := ch.data[off:end]
			if ch.isC2S {
				emit(clientIP, serverIP, cPort, sPort, cSeq, sSeq, false, true, false, part)
				cSeq += uint32(len(part))
			} else {
				emit(serverIP, clientIP, sPort, cPort, sSeq, cSeq, false, true, false, part)
				sSeq += uint32(len(part))
			}
		}
	}

	emit(clientIP, serverIP, cPort, sPort, cSeq, sSeq, false, true, true, nil)
	emit(serverIP, clientIP, sPort, cPort, sSeq, cSeq+1, false, true, true, nil)
	return &buf
}

func runLiveTLSHandshakeCapture(t *testing.T, minVer, maxVer uint16, sni string, cipherSuites []uint16) []wireChunk {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: sni},
		DNSNames:              []string{sni},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	serverRaw, clientRaw := net.Pipe()
	_ = serverRaw.SetDeadline(time.Now().Add(5 * time.Second))
	_ = clientRaw.SetDeadline(time.Now().Add(5 * time.Second))
	var mu sync.Mutex
	var chunks []wireChunk

	srvConn := tls.Server(&recordedConn{Conn: serverRaw, mu: &mu, chunks: &chunks, isC2S: false}, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
		CipherSuites: cipherSuites,
	})
	cliConn := tls.Client(&recordedConn{Conn: clientRaw, mu: &mu, chunks: &chunks, isC2S: true}, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         minVer,
		MaxVersion:         maxVer,
		CipherSuites:       cipherSuites,
	})

	errCh := make(chan error, 2)
	go func() {
		defer srvConn.Close()
		errCh <- srvConn.Handshake()
	}()
	go func() {
		defer cliConn.Close()
		errCh <- cliConn.Handshake()
	}()

	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("live TLS handshake error: %v", err)
		}
	}
	return chunks
}

func TestInspectLiveCryptoTLS12AndTLS13WireBytes(t *testing.T) {
	// 1. Live Go crypto/tls 1.2 handshake with RSA-2048 certificate.
	chunks12 := runLiveTLSHandshakeCapture(
		t,
		tls.VersionTLS12,
		tls.VersionTLS12,
		"live-tls12.internal",
		[]uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	)
	obs12, err := capture.InspectPCAPReader(buildPCAPFromChunks(t, chunks12))
	if err != nil {
		t.Fatalf("InspectPCAPReader TLS 1.2: %v", err)
	}
	f12 := BuildFindings(obs12)
	if len(f12) != 1 {
		t.Fatalf("expected 1 correlated TLS 1.2 finding, got %d", len(f12))
	}
	if f12[0].Asset.SNI != "live-tls12.internal" {
		t.Fatalf("expected SNI live-tls12.internal, got %q", f12[0].Asset.SNI)
	}
	if f12[0].Crypto.TLSVersion != "TLS 1.2" || f12[0].Crypto.CipherSuite != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Fatalf("unexpected TLS 1.2 crypto: %+v", f12[0].Crypto)
	}
	if f12[0].Crypto.KeySizeBits != 2048 || f12[0].Crypto.Certificate == nil || f12[0].Crypto.Certificate.Subject != "CN=live-tls12.internal" {
		t.Fatalf("unexpected TLS 1.2 cert: %+v", f12[0].Crypto.Certificate)
	}

	// 2. Live Go crypto/tls 1.3 handshake.
	chunks13 := runLiveTLSHandshakeCapture(t, tls.VersionTLS13, tls.VersionTLS13, "live-tls13.internal", nil)
	obs13, err := capture.InspectPCAPReader(buildPCAPFromChunks(t, chunks13))
	if err != nil {
		t.Fatalf("InspectPCAPReader TLS 1.3: %v", err)
	}
	f13 := BuildFindings(obs13)
	if len(f13) != 1 {
		t.Fatalf("expected 1 correlated TLS 1.3 finding, got %d", len(f13))
	}
	if f13[0].Asset.SNI != "live-tls13.internal" || f13[0].Crypto.TLSVersion != "TLS 1.3" {
		t.Fatalf("unexpected TLS 1.3 finding: %+v", f13[0])
	}
	if f13[0].Crypto.CipherSuite == "" {
		t.Fatalf("expected negotiated TLS 1.3 cipher suite")
	}
}
