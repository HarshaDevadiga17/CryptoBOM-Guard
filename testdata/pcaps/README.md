# PCAP Test Fixtures

Sanitized TLS handshake `.pcap` captures for offline `cryptobom-tls` integration tests:

1. `tls12-weak-rsa1024.pcap` — Bidirectional TLS 1.2 handshake (`payments.internal`) negotiating `TLS_RSA_WITH_AES_128_CBC_SHA` with an RSA-1024 leaf certificate split across multiple TCP segments.
2. `tls13-x25519.pcap` — Bidirectional TLS 1.3 handshake (`api.internal`) negotiating `TLS_AES_128_GCM_SHA256` with `x25519` key share.
3. `tls13-pqc-hybrid.pcap` — Bidirectional TLS 1.3 handshake (`pqc-vault.internal`) negotiating `TLS_AES_256_GCM_SHA384` with `X25519MLKEM768` hybrid key share.

To regenerate these fixtures:

```powershell
cd sensors/tls-go
go run ./cmd/genfixtures --out ../../testdata/pcaps
```
