package tlsrecord

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func buildTLSRecord(contentType uint8, version uint16, payload []byte) []byte {
	buf := make([]byte, 5+len(payload))
	buf[0] = contentType
	binary.BigEndian.PutUint16(buf[1:3], version)
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(payload)))
	copy(buf[5:], payload)
	return buf
}

func buildHandshakeMsg(hsType uint8, body []byte) []byte {
	buf := make([]byte, 4+len(body))
	buf[0] = hsType
	buf[1] = byte(len(body) >> 16)
	buf[2] = byte(len(body) >> 8)
	buf[3] = byte(len(body))
	copy(buf[4:], body)
	return buf
}

func TestReadHandshakeMessagesAcrossMultipleRecords(t *testing.T) {
	body := bytes.Repeat([]byte{0xaa}, 20)
	hs := buildHandshakeMsg(HandshakeClientHello, body)

	// Split one handshake message across two TLS records.
	rec1 := buildTLSRecord(ContentTypeHandshake, 0x0301, hs[:10])
	rec2 := buildTLSRecord(ContentTypeHandshake, 0x0301, hs[10:])
	stream := append(rec1, rec2...)

	msgs, err := ReadHandshakeMessages(bytes.NewReader(stream))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 handshake message, got %d", len(msgs))
	}
	if msgs[0].Type != HandshakeClientHello {
		t.Fatalf("expected ClientHello, got 0x%02x", msgs[0].Type)
	}
	if !bytes.Equal(msgs[0].Body, body) {
		t.Fatalf("reassembled body mismatch")
	}
}
