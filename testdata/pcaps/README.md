# PCAP Test Fixtures

Place sanitized TLS handshake `.pcap` captures here for offline `cryptobom-tls` tests (Day 6):

1. `tls12-weak-rsa1024.pcap` — TLS 1.2 handshake negotiating a legacy cipher suite and presenting an RSA-1024 leaf certificate.
2. `tls13-x25519.pcap` — TLS 1.3 handshake advertising `supported_versions`, `supported_groups`, and `key_share`.
