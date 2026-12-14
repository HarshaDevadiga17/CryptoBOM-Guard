package capture

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/HarshaDevadiga17/CryptoBOM-Guard/sensors/tls-go/internal/tlsrecord"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/google/gopacket/tcpassembly"
	"github.com/google/gopacket/tcpassembly/tcpreader"
)

type ObservedHandshake struct {
	SrcEndpoint string
	DstEndpoint string
	Timestamp   time.Time
	Messages    []tlsrecord.HandshakeMessage
}

type tlsStreamFactory struct {
	mu         sync.Mutex
	wg         sync.WaitGroup
	timestamps map[string]time.Time
	observed   []ObservedHandshake
}

func newTLSStreamFactory() *tlsStreamFactory {
	return &tlsStreamFactory{
		timestamps: make(map[string]time.Time),
	}
}

func (f *tlsStreamFactory) recordTimestamp(netFlow, transportFlow gopacket.Flow, ts time.Time) {
	if ts.IsZero() {
		return
	}
	key := fmt.Sprintf("%s:%s->%s:%s", netFlow.Src(), transportFlow.Src(), netFlow.Dst(), transportFlow.Dst())
	f.mu.Lock()
	if _, exists := f.timestamps[key]; !exists {
		f.timestamps[key] = ts.UTC()
	}
	f.mu.Unlock()
}

type tlsStream struct {
	factory   *tlsStreamFactory
	net       gopacket.Flow
	transport gopacket.Flow
	r         tcpreader.ReaderStream
}

func (f *tlsStreamFactory) New(netFlow, transportFlow gopacket.Flow) tcpassembly.Stream {
	s := &tlsStream{
		factory:   f,
		net:       netFlow,
		transport: transportFlow,
		r:         tcpreader.NewReaderStream(),
	}
	f.wg.Add(1)
	go s.run()
	return &s.r
}

func (s *tlsStream) run() {
	defer s.factory.wg.Done()
	msgs, err := tlsrecord.ReadHandshakeMessages(&s.r)
	// Drain remaining stream bytes so TCP assembly never blocks.
	_, _ = io.Copy(io.Discard, &s.r)
	if err != nil || len(msgs) == 0 {
		return
	}

	src := fmt.Sprintf("%s:%s", s.net.Src(), s.transport.Src())
	dst := fmt.Sprintf("%s:%s", s.net.Dst(), s.transport.Dst())
	key := src + "->" + dst

	s.factory.mu.Lock()
	ts := s.factory.timestamps[key]
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	s.factory.observed = append(s.factory.observed, ObservedHandshake{
		SrcEndpoint: src,
		DstEndpoint: dst,
		Timestamp:   ts,
		Messages:    msgs,
	})
	s.factory.mu.Unlock()
}

func InspectPCAPFile(path string) ([]ObservedHandshake, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open pcap %s: %w", path, err)
	}
	defer f.Close()

	return InspectPCAPReader(f)
}

func InspectPCAPReader(r io.Reader) ([]ObservedHandshake, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("peek capture header: %w", err)
	}

	var packetSource *gopacket.PacketSource
	if binary.LittleEndian.Uint32(magic) == 0x0a0d0d0a {
		ngReader, err := pcapgo.NewNgReader(br, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			return nil, fmt.Errorf("init pcapng reader: %w", err)
		}
		packetSource = gopacket.NewPacketSource(ngReader, ngReader.LinkType())
	} else {
		pcapReader, err := pcapgo.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("init pcap reader: %w", err)
		}
		packetSource = gopacket.NewPacketSource(pcapReader, pcapReader.LinkType())
	}

	factory := newTLSStreamFactory()
	streamPool := tcpassembly.NewStreamPool(factory)
	assembler := tcpassembly.NewAssembler(streamPool)

	for packet := range packetSource.Packets() {
		netLayer := packet.NetworkLayer()
		tcpLayer := packet.Layer(layers.LayerTypeTCP)
		if netLayer == nil || tcpLayer == nil {
			continue
		}
		tcp, ok := tcpLayer.(*layers.TCP)
		if !ok {
			continue
		}
		netFlow := netLayer.NetworkFlow()
		factory.recordTimestamp(netFlow, tcp.TransportFlow(), packet.Metadata().Timestamp)
		assembler.AssembleWithTimestamp(netFlow, tcp, packet.Metadata().Timestamp)
	}

	assembler.FlushAll()
	factory.wg.Wait()

	return factory.observed, nil
}
