package session

import (
	"crypto/rc4"
	"crypto/tls"
)

func LegacySessionCipher(key []byte) (*rc4.Cipher, error) {
	return rc4.NewCipher(key)
}

func LegacyServerTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS10,
	}
}
