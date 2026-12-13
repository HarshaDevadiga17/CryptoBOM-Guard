package tlsserver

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

// BuildServerHello builds a wire-format ServerHello handshake body for fixtures and tests.
func BuildServerHello(legacyVer uint16, cipherSuite uint16, supportedVer uint16, keyShareGroup uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, legacyVer)
	body.Write(bytes.Repeat([]byte{0x22}, 32))
	body.WriteByte(0x00) // empty session_id
	_ = binary.Write(&body, binary.BigEndian, cipherSuite)
	body.WriteByte(0x00) // null compression

	var exts bytes.Buffer
	if supportedVer != 0 {
		var ver [2]byte
		binary.BigEndian.PutUint16(ver[:], supportedVer)
		exts.Write(buildExtension(extSupportedVersions, ver[:]))
	}
	if keyShareGroup != 0 {
		var ks bytes.Buffer
		dummyKey := bytes.Repeat([]byte{0x55}, 32)
		_ = binary.Write(&ks, binary.BigEndian, keyShareGroup)
		_ = binary.Write(&ks, binary.BigEndian, uint16(len(dummyKey)))
		ks.Write(dummyKey)
		exts.Write(buildExtension(extKeyShare, ks.Bytes()))
	}

	if exts.Len() > 0 {
		_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
		body.Write(exts.Bytes())
	}

	return body.Bytes()
}

// BuildCertificateMessage encodes one or more DER X.509 certs into a TLS 1.2 Certificate handshake body.
func BuildCertificateMessage(derCerts [][]byte) []byte {
	var list bytes.Buffer
	for _, der := range derCerts {
		list.WriteByte(byte(len(der) >> 16))
		list.WriteByte(byte(len(der) >> 8))
		list.WriteByte(byte(len(der)))
		list.Write(der)
	}

	total := list.Len()
	var out bytes.Buffer
	out.WriteByte(byte(total >> 16))
	out.WriteByte(byte(total >> 8))
	out.WriteByte(byte(total))
	out.Write(list.Bytes())
	return out.Bytes()
}
