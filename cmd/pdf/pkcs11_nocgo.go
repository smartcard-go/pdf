//go:build !cgo

package main

import (
	"crypto"
	"crypto/x509"
	"errors"
)

var errPKCS11RequiresCGO = errors.New("PKCS#11 URI support requires a cgo-enabled build (rebuild with CGO_ENABLED=1); use --piv for pure-Go smart card access")

func openPKCS11Signer(_, _ string) (*x509.Certificate, crypto.Signer, func(), error) {
	return nil, nil, nil, errPKCS11RequiresCGO
}

func openPKCS11Decrypter(_, _ string) (*x509.Certificate, any, func(), error) {
	return nil, nil, nil, errPKCS11RequiresCGO
}
