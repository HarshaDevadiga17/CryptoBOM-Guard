//go:build !libpcap

package capture

import "fmt"

func InspectLiveInterface(iface, bpfFilter string) ([]ObservedHandshake, error) {
	return nil, fmt.Errorf(
		"live capture on %q (filter %q) requires libpcap/Npcap; rebuild with `-tags libpcap` or pass `--pcap <file>`",
		iface,
		bpfFilter,
	)
}
