package samples

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/tls"
)

func WeakHash(data []byte) [16]byte {
	return md5.Sum(data)
}

func WeakStreamCipher(key []byte) (*rc4.Cipher, error) {
	return rc4.NewCipher(key)
}

func WeakRSAKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

func WeakTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS10,
	}
}
