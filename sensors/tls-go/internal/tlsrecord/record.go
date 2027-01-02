package tlsrecord

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	ContentTypeChangeCipherSpec uint8 = 0x14
	ContentTypeAlert            uint8 = 0x15
	ContentTypeHandshake        uint8 = 0x16
	ContentTypeApplicationData  uint8 = 0x17

	HandshakeClientHello uint8 = 0x01
	HandshakeServerHello uint8 = 0x02
	HandshakeCertificate uint8 = 0x0b
	HandshakeServerDone  uint8 = 0x0e

	maxTLSRecordPayload = 16384 + 2048
	maxHandshakeMsgSize = 256 * 1024
)

type HandshakeMessage struct {
	RecordVersion uint16
	Type          uint8
	Body          []byte
}

func FormatTLSVersion(v uint16) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func HandshakeTypeName(t uint8) string {
	switch t {
	case HandshakeClientHello:
		return "ClientHello"
	case HandshakeServerHello:
		return "ServerHello"
	case HandshakeCertificate:
		return "Certificate"
	case HandshakeServerDone:
		return "ServerHelloDone"
	default:
		return fmt.Sprintf("Handshake(0x%02x)", t)
	}
}

func isValidTLSVersion(v uint16) bool {
	return v >= 0x0300 && v <= 0x0304
}

// ReadHandshakeMessages reads TLS records from a reassembled TCP stream and extracts
// individual TLS Handshake messages (handling multi-record handshake fragments).
func ReadHandshakeMessages(r io.Reader) ([]HandshakeMessage, error) {
	var messages []HandshakeMessage
	var handshakeBuf []byte
	var firstRecordVer uint16
	header := make([]byte, 5)

	for {
		if _, err := io.ReadFull(r, header); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				return messages, nil
			}
			return messages, err
		}

		contentType := header[0]
		recordVer := binary.BigEndian.Uint16(header[1:3])
		recordLen := int(binary.BigEndian.Uint16(header[3:5]))

		if !isValidTLSVersion(recordVer) || recordLen == 0 || recordLen > maxTLSRecordPayload {
			return messages, nil
		}

		payload := make([]byte, recordLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return messages, nil
		}

		switch contentType {
		case ContentTypeHandshake:
			if len(handshakeBuf) == 0 {
				firstRecordVer = recordVer
			}
			handshakeBuf = append(handshakeBuf, payload...)
			if len(handshakeBuf) > maxHandshakeMsgSize {
				return messages, nil
			}

			for len(handshakeBuf) >= 4 {
				msgType := handshakeBuf[0]
				msgLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
				if msgLen > maxHandshakeMsgSize {
					return messages, nil
				}
				if len(handshakeBuf) < 4+msgLen {
					break
				}
				body := make([]byte, msgLen)
				copy(body, handshakeBuf[4:4+msgLen])
				messages = append(messages, HandshakeMessage{
					RecordVersion: firstRecordVer,
					Type:          msgType,
					Body:          body,
				})
				handshakeBuf = handshakeBuf[4+msgLen:]
				firstRecordVer = recordVer
			}
		case ContentTypeChangeCipherSpec, ContentTypeApplicationData:
			// Once ChangeCipherSpec or encrypted ApplicationData begins, stop parsing plaintext handshakes on this half-stream.
			return messages, nil
		case ContentTypeAlert:
			continue
		default:
			return messages, nil
		}
	}
}
