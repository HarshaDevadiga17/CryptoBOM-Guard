package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlshello"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsserver"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func wrapHandshakeRecord(recordVer uint16, hsType uint8, body []byte) []byte {
	hs := make([]byte, 4+len(body))
	hs[0] = hsType
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = tlsrecord.ContentTypeHandshake
	binary.BigEndian.PutUint16(rec[1:3], recordVer)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func serializeTCPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, syn, ackFlag, fin bool, payload []byte) ([]byte, error) {
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip4 := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    srcIP,
		DstIP:    dstIP,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     seq,
		Ack:     ack,
		SYN:     syn,
		ACK:     ackFlag,
		FIN:     fin,
		Window:  65535,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
		return nil, err
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip4, tcp, gopacket.Payload(payload)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeBidirectionalSessionPCAP(path string, clientIP, serverIP net.IP, clientPort uint16, clientPayload, serverPayload []byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		return err
	}

	cSeq := uint32(1000)
	sSeq := uint32(5000)
	baseTime := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	step := 0

	emit := func(pkt []byte) error {
		ci := gopacket.CaptureInfo{
			Timestamp:     baseTime.Add(time.Duration(step) * time.Millisecond),
			CaptureLength: len(pkt),
			Length:        len(pkt),
		}
		step++
		return w.WritePacket(ci, pkt)
	}

	// TCP 3-way handshake.
	syn, err := serializeTCPPacket(clientIP, serverIP, clientPort, 443, cSeq, 0, true, false, false, nil)
	if err != nil {
		return err
	}
	cSeq++
	if err := emit(syn); err != nil {
		return err
	}

	synAck, err := serializeTCPPacket(serverIP, clientIP, 443, clientPort, sSeq, cSeq, true, true, false, nil)
	if err != nil {
		return err
	}
	sSeq++
	if err := emit(synAck); err != nil {
		return err
	}

	ackPkt, err := serializeTCPPacket(clientIP, serverIP, clientPort, 443, cSeq, sSeq, false, true, false, nil)
	if err != nil {
		return err
	}
	if err := emit(ackPkt); err != nil {
		return err
	}

	// ClientHello segment.
	chPkt, err := serializeTCPPacket(clientIP, serverIP, clientPort, 443, cSeq, sSeq, false, true, false, clientPayload)
	if err != nil {
		return err
	}
	cSeq += uint32(len(clientPayload))
	if err := emit(chPkt); err != nil {
		return err
	}

	// Server response split into up to 400-byte TCP segments to exercise stream reassembly.
	for off := 0; off < len(serverPayload); off += 400 {
		end := off + 400
		if end > len(serverPayload) {
			end = len(serverPayload)
		}
		chunk := serverPayload[off:end]
		sPkt, err := serializeTCPPacket(serverIP, clientIP, 443, clientPort, sSeq, cSeq, false, true, false, chunk)
		if err != nil {
			return err
		}
		sSeq += uint32(len(chunk))
		if err := emit(sPkt); err != nil {
			return err
		}
	}

	// Graceful FINs.
	cFin, err := serializeTCPPacket(clientIP, serverIP, clientPort, 443, cSeq, sSeq, false, true, true, nil)
	if err != nil {
		return err
	}
	if err := emit(cFin); err != nil {
		return err
	}
	sFin, err := serializeTCPPacket(serverIP, clientIP, 443, clientPort, sSeq, cSeq+1, false, true, true, nil)
	if err != nil {
		return err
	}
	return emit(sFin)
}

func generateSelfSignedRSA1024(cn string) ([]byte, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(20261214),
		Subject:            pkix.Name{CommonName: cn},
		NotBefore:          time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:           time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
}

func main() {
	outDir := flag.String("out", "../../testdata/pcaps", "Output directory for generated .pcap fixtures")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *outDir, err)
		os.Exit(1)
	}

	// 1. TLS 1.2 weak RSA-1024 session.
	certDER, err := generateSelfSignedRSA1024("payments.internal")
	if err != nil {
		fmt.Fprintf(os.Stderr, "generate cert: %v\n", err)
		os.Exit(1)
	}
	ch12 := wrapHandshakeRecord(0x0301, tlsrecord.HandshakeClientHello,
		tlshello.BuildClientHello("payments.internal", []uint16{0x002f, 0x000a}, []uint16{0x0303}, []uint16{0x0017}, 0),
	)
	sh12 := wrapHandshakeRecord(0x0303, tlsrecord.HandshakeServerHello,
		tlsserver.BuildServerHello(0x0303, 0x002f, 0, 0),
	)
	certMsg := wrapHandshakeRecord(0x0303, tlsrecord.HandshakeCertificate,
		tlsserver.BuildCertificateMessage([][]byte{certDER}),
	)
	if err := writeBidirectionalSessionPCAP(
		filepath.Join(*outDir, "tls12-weak-rsa1024.pcap"),
		net.ParseIP("10.0.1.10").To4(),
		net.ParseIP("10.0.1.25").To4(),
		54321,
		ch12,
		append(sh12, certMsg...),
	); err != nil {
		fmt.Fprintf(os.Stderr, "write tls12 pcap: %v\n", err)
		os.Exit(1)
	}

	// 2. TLS 1.3 classical X25519 session.
	ch13 := wrapHandshakeRecord(0x0301, tlsrecord.HandshakeClientHello,
		tlshello.BuildClientHello("api.internal", []uint16{0x1301, 0xc02f}, []uint16{0x0304, 0x0303}, []uint16{0x001d, 0x0017}, 0x001d),
	)
	sh13 := wrapHandshakeRecord(0x0303, tlsrecord.HandshakeServerHello,
		tlsserver.BuildServerHello(0x0303, 0x1301, 0x0304, 0x001d),
	)
	if err := writeBidirectionalSessionPCAP(
		filepath.Join(*outDir, "tls13-x25519.pcap"),
		net.ParseIP("10.0.2.15").To4(),
		net.ParseIP("10.0.2.50").To4(),
		55100,
		ch13,
		sh13,
	); err != nil {
		fmt.Fprintf(os.Stderr, "write tls13 pcap: %v\n", err)
		os.Exit(1)
	}

	// 3. TLS 1.3 PQC hybrid X25519MLKEM768 session.
	chPQC := wrapHandshakeRecord(0x0301, tlsrecord.HandshakeClientHello,
		tlshello.BuildClientHello("pqc-vault.internal", []uint16{0x1302, 0x1301}, []uint16{0x0304}, []uint16{0x11ec, 0x001d}, 0x11ec),
	)
	shPQC := wrapHandshakeRecord(0x0303, tlsrecord.HandshakeServerHello,
		tlsserver.BuildServerHello(0x0303, 0x1302, 0x0304, 0x11ec),
	)
	if err := writeBidirectionalSessionPCAP(
		filepath.Join(*outDir, "tls13-pqc-hybrid.pcap"),
		net.ParseIP("10.0.3.20").To4(),
		net.ParseIP("10.0.3.80").To4(),
		55200,
		chPQC,
		shPQC,
	); err != nil {
		fmt.Fprintf(os.Stderr, "write tls13 pqc pcap: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Generated 3 PCAP fixtures in %s\n", *outDir)
}
