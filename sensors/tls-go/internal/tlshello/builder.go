package tlshello

import (
	"bytes"
	"encoding/binary"
)

func buildExtension(extType uint16, data []byte) []byte {
	buf := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(buf[0:2], extType)
	binary.BigEndian.PutUint16(buf[2:4], uint16(len(data)))
	copy(buf[4:], data)
	return buf
}

// BuildClientHello constructs a wire-format ClientHello handshake body for fixtures and tests.
func BuildClientHello(sni string, cipherSuites []uint16, versions []uint16, groups []uint16, keyShareGroup uint16) []byte {
	var body bytes.Buffer
	// Legacy version TLS 1.2 (0x0303) + 32-byte random + 0 session_id.
	body.Write([]byte{0x03, 0x03})
	body.Write(bytes.Repeat([]byte{0x11}, 32))
	body.WriteByte(0x00)

	var csBuf bytes.Buffer
	for _, cs := range cipherSuites {
		_ = binary.Write(&csBuf, binary.BigEndian, cs)
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(csBuf.Len()))
	body.Write(csBuf.Bytes())

	// Compression methods: 1 method (null = 0x00).
	body.Write([]byte{0x01, 0x00})

	var exts bytes.Buffer
	if sni != "" {
		var sniExt bytes.Buffer
		entryLen := 1 + 2 + len(sni)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(entryLen))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(sni)))
		sniExt.WriteString(sni)
		exts.Write(buildExtension(extServerName, sniExt.Bytes()))
	}
	if len(versions) > 0 {
		var verExt bytes.Buffer
		verExt.WriteByte(byte(len(versions) * 2))
		for _, v := range versions {
			_ = binary.Write(&verExt, binary.BigEndian, v)
		}
		exts.Write(buildExtension(extSupportedVersions, verExt.Bytes()))
	}
	if len(groups) > 0 {
		var grpExt bytes.Buffer
		_ = binary.Write(&grpExt, binary.BigEndian, uint16(len(groups)*2))
		for _, g := range groups {
			_ = binary.Write(&grpExt, binary.BigEndian, g)
		}
		exts.Write(buildExtension(extSupportedGroups, grpExt.Bytes()))
	}
	if keyShareGroup != 0 {
		var ksExt bytes.Buffer
		dummyKey := bytes.Repeat([]byte{0x42}, 32)
		_ = binary.Write(&ksExt, binary.BigEndian, uint16(4+len(dummyKey)))
		_ = binary.Write(&ksExt, binary.BigEndian, keyShareGroup)
		_ = binary.Write(&ksExt, binary.BigEndian, uint16(len(dummyKey)))
		ksExt.Write(dummyKey)
		exts.Write(buildExtension(extKeyShare, ksExt.Bytes()))
	}

	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())
	return body.Bytes()
}
