//go:build libpcap

package capture

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/tcpassembly"
)

func InspectLiveInterface(iface, bpfFilter string) ([]ObservedHandshake, error) {
	handle, err := pcap.OpenLive(iface, 65535, true, pcap.BlockForever)
	if err != nil {
		return nil, fmt.Errorf("open live interface %s: %w", iface, err)
	}
	defer handle.Close()

	if bpfFilter != "" {
		if err := handle.SetBPFFilter(bpfFilter); err != nil {
			return nil, fmt.Errorf("set BPF filter %q: %w", bpfFilter, err)
		}
	}

	factory := newTLSStreamFactory()
	streamPool := tcpassembly.NewStreamPool(factory)
	assembler := tcpassembly.NewAssembler(streamPool)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			assembler.FlushAll()
			factory.wg.Wait()
			return factory.observed, nil
		case packet, ok := <-packetSource.Packets():
			if !ok {
				assembler.FlushAll()
				factory.wg.Wait()
				return factory.observed, nil
			}
			netLayer := packet.NetworkLayer()
			tcpLayer := packet.Layer(layers.LayerTypeTCP)
			if netLayer == nil || tcpLayer == nil {
				continue
			}
			if tcp, ok := tcpLayer.(*layers.TCP); ok {
				netFlow := netLayer.NetworkFlow()
				factory.recordTimestamp(netFlow, tcp.TransportFlow(), packet.Metadata().Timestamp)
				assembler.AssembleWithTimestamp(netFlow, tcp, packet.Metadata().Timestamp)
			}
		case <-ticker.C:
			assembler.FlushOlderThan(time.Now().Add(-2 * time.Minute))
		}
	}
}
