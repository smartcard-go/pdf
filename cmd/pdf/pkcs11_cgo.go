//go:build cgo

package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/x509"
	"errors"
	"fmt"
	"io"

	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/pkcs11"
	p11client "github.com/smartcard-go/pkcs11/client"
	"github.com/smartcard-go/pkcs11/uri"
)

type pkcs11DecrypterAdapter struct {
	sess *p11client.Session
	priv p11client.ObjectHandle
	dec  *p11client.Decrypter
}

var (
	_ crypto.Decrypter = (*pkcs11DecrypterAdapter)(nil)
	_ cms.KeyAgreement = (*pkcs11DecrypterAdapter)(nil)
)

func (a *pkcs11DecrypterAdapter) Public() crypto.PublicKey { return a.dec.Public() }

func (a *pkcs11DecrypterAdapter) Decrypt(r io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return a.dec.Decrypt(r, msg, opts)
}

func (a *pkcs11DecrypterAdapter) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	return a.sess.ECDH(a.priv, remote.Bytes())
}

func openPKCS11Signer(rawURI, modulePath string) (cert *x509.Certificate, signer crypto.Signer, cleanup func(), err error) {
	res, privHandle, certObj, pin, err := openPKCS11KeyAndCert(rawURI, modulePath)
	if err != nil {
		return nil, nil, nil, err
	}
	var opts []p11client.KeyOption
	if len(pin) > 0 {
		opts = append(opts, p11client.WithContextPIN(pin))
		clear(pin)
	}
	s, err := res.Session.Signer(0, privHandle, opts...)
	if err != nil {
		_ = res.Close()
		return nil, nil, nil, fmt.Errorf("pkcs11 signer: %w", err)
	}
	return certObj, s, func() { _ = res.Close() }, nil
}

func openPKCS11Decrypter(rawURI, modulePath string) (cert *x509.Certificate, key any, cleanup func(), err error) {
	res, privHandle, certObj, pin, err := openPKCS11KeyAndCert(rawURI, modulePath)
	if err != nil {
		return nil, nil, nil, err
	}
	var opts []p11client.KeyOption
	if len(pin) > 0 {
		opts = append(opts, p11client.WithContextPIN(pin))
		clear(pin)
	}
	dec, err := res.Session.Decrypter(0, privHandle, opts...)
	if err != nil {
		_ = res.Close()
		return nil, nil, nil, fmt.Errorf("pkcs11 decrypter: %w", err)
	}
	return certObj, &pkcs11DecrypterAdapter{
		sess: res.Session,
		priv: privHandle,
		dec:  dec,
	}, func() { _ = res.Close() }, nil
}

func openPKCS11KeyAndCert(rawURI, modulePath string) (*p11client.URIResult, p11client.ObjectHandle, *x509.Certificate, []byte, error) {
	parsed, err := uri.Parse(rawURI)
	if err != nil {
		return nil, 0, nil, nil, fmt.Errorf("parse PKCS#11 URI: %w", err)
	}
	pin, hasPIN, err := parsed.ResolvePIN()
	if err != nil {
		return nil, 0, nil, nil, err
	}

	res, err := p11client.OpenURI(rawURI, modulePath)
	if err != nil {
		clear(pin)
		return nil, 0, nil, nil, err
	}

	if !hasPIN {
		prompter := termio.NewPrompter()
		prompted, perr := prompter.Secret("PKCS11_PIN", fmt.Sprintf("PKCS#11 PIN (%s): ", res.TokenInfo.Label))
		if perr == nil && len(prompted) > 0 {
			if err := res.Session.Login(pkcs11.UserNormal, prompted); err != nil && !errors.Is(err, pkcs11.ErrUserAlreadyLoggedIn) {
				clear(prompted)
				_ = res.Close()
				return nil, 0, nil, nil, fmt.Errorf("pkcs11 login: %w", err)
			}
			pin = prompted
		}
	}

	// Find private key matching URI template (adding CKO_PRIVATE_KEY if type not specified).
	privTmpl := parsed.ObjectTemplate()
	hasClass := false
	for _, a := range privTmpl {
		if a.Type == pkcs11.AttrClass {
			hasClass = true
			break
		}
	}
	if !hasClass {
		privTmpl = append([]pkcs11.Attribute{pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassPrivateKey))}, privTmpl...)
	}
	privHandles, err := res.Session.FindObjects(privTmpl...)
	if err != nil || len(privHandles) == 0 {
		clear(pin)
		_ = res.Close()
		return nil, 0, nil, nil, fmt.Errorf("pkcs11: no private key found for %s", parsed.Redacted())
	}
	privHandle := privHandles[0]

	// Match corresponding X.509 certificate by CKA_ID (falling back to first cert on token).
	var certObj *x509.Certificate
	if id, err := res.Session.GetAttribute(privHandle, pkcs11.AttrID); err == nil && len(id) > 0 {
		if certs, err := res.Session.FindObjects(
			pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassCertificate)),
			pkcs11.AttrBytes(pkcs11.AttrID, id),
		); err == nil && len(certs) > 0 {
			certObj, _ = res.Session.Certificate(certs[0])
		}
	}
	if certObj == nil {
		if certs, err := res.Session.FindObjects(
			pkcs11.AttrUlong(pkcs11.AttrClass, uint64(pkcs11.ClassCertificate)),
		); err == nil && len(certs) > 0 {
			certObj, _ = res.Session.Certificate(certs[0])
		}
	}
	if certObj == nil {
		clear(pin)
		_ = res.Close()
		return nil, 0, nil, nil, errors.New("pkcs11: no matching X.509 certificate found on token (pass --cert to supply one explicitly)")
	}
	return res, privHandle, certObj, pin, nil
}
