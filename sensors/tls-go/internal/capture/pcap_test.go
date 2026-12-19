package capture

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlshello"
	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func buildPacketBytes(t *testing.T, srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, syn, ack, fin bool, payload []byte) []byte {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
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
		SYN:     syn,
		ACK:     ack,
		FIN:     fin,
		Window:  65535,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip4); err != nil {
		t.Fatalf("set checksum network layer: %v", err)
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip4, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("serialize packet: %v", err)
	}
	return buf.Bytes()
}

func TestInspectPCAPReaderReassemblesFragmentedTLSRecord(t *testing.T) {
	// Build a valid TLS ClientHello split across two TCP segments.
	hsBody := tlshello.BuildClientHello(
		"checkout.internal",
		[]uint16{0xc02f, 0x002f},
		[]uint16{0x0304, 0x0303},
		[]uint16{0x001d, 0x0017},
		0x001d,
	)
	hsMsg := make([]byte, 4+len(hsBody))
	hsMsg[0] = tlsrecord.HandshakeClientHello
	hsMsg[1] = byte(len(hsBody) >> 16)
	hsMsg[2] = byte(len(hsBody) >> 8)
	hsMsg[3] = byte(len(hsBody))
	copy(hsMsg[4:], hsBody)

	tlsRec := make([]byte, 5+len(hsMsg))
	tlsRec[0] = tlsrecord.ContentTypeHandshake
	binary.BigEndian.PutUint16(tlsRec[1:3], 0x0301)
	binary.BigEndian.PutUint16(tlsRec[3:5], uint16(len(hsMsg)))
	copy(tlsRec[5:], hsMsg)

	split := len(tlsRec) / 2
	part1 := tlsRec[:split]
	part2 := tlsRec[split:]

	var pcapBuf bytes.Buffer
	w := pcapgo.NewWriter(&pcapBuf)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("write pcap header: %v", err)
	}

	clientIP := net.ParseIP("10.0.1.10").To4()
	serverIP := net.ParseIP("10.0.1.25").To4()
	now := time.Unix(1700000000, 0)

	packets := [][]byte{
		buildPacketBytes(t, clientIP, serverIP, 54321, 443, 100, true, false, false, nil),
		buildPacketBytes(t, clientIP, serverIP, 54321, 443, 101, false, true, false, part1),
		buildPacketBytes(t, clientIP, serverIP, 54321, 443, 101+uint32(len(part1)), false, true, false, part2),
		buildPacketBytes(t, clientIP, serverIP, 54321, 443, 101+uint32(len(tlsRec)), false, true, true, nil),
	}

	for i, pkt := range packets {
		ci := gopacket.CaptureInfo{
			Timestamp:     now.Add(time.Duration(i) * time.Millisecond),
			CaptureLength: len(pkt),
			Length:        len(pkt),
		}
		if err := w.WritePacket(ci, pkt); err != nil {
			t.Fatalf("write packet %d: %v", i, err)
		}
	}

	observed, err := InspectPCAPReader(&pcapBuf)
	if err != nil {
		t.Fatalf("InspectPCAPReader failed: %v", err)
	}
	if len(observed) != 1 {
		t.Fatalf("expected 1 observed stream, got %d", len(observed))
	}
	if len(observed[0].Messages) != 1 {
		t.Fatalf("expected 1 handshake message, got %d", len(observed[0].Messages))
	}
	if observed[0].Messages[0].Type != tlsrecord.HandshakeClientHello {
		t.Fatalf("expected ClientHello, got 0x%02x", observed[0].Messages[0].Type)
	}
	ch, err := tlshello.ParseClientHello(observed[0].Messages[0].Body)
	if err != nil {
		t.Fatalf("ParseClientHello on reassembled stream failed: %v", err)
	}
	if ch.SNI != "checkout.internal" {
		t.Fatalf("expected SNI checkout.internal, got %q", ch.SNI)
	}
}
