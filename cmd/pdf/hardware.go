package main

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
)

// pcscTransport adapts *pcsc.Conn to piv.Transport[*pcsc.Tx].
type pcscTransport struct {
	conn *pcsc.Conn
}

func (t pcscTransport) Transact(ctx context.Context, fn func(*pcsc.Tx) error) error {
	return t.conn.Transact(ctx, fn)
}

// pivDecrypterAdapter wraps *piv.Decrypter to satisfy both crypto.Decrypter
// (RSA) and cms.KeyAgreement (ECC P-256/P-384 ECDH).
type pivDecrypterAdapter struct {
	ctx context.Context
	dec *piv.Decrypter
}

var (
	_ crypto.Decrypter = (*pivDecrypterAdapter)(nil)
	_ cms.KeyAgreement = (*pivDecrypterAdapter)(nil)
)

func (a *pivDecrypterAdapter) Public() crypto.PublicKey { return a.dec.Public() }

func (a *pivDecrypterAdapter) Decrypt(r io.Reader, msg []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	return a.dec.DecryptContext(a.ctx, msg, opts)
}

func (a *pivDecrypterAdapter) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	return a.dec.ECDH(a.ctx, remote)
}

func parsePIVSlot(spec, fallback string) (piv.Slot, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		s = fallback
	}
	var slot piv.Slot
	if err := slot.UnmarshalText([]byte(s)); err != nil {
		return 0, fmt.Errorf("invalid PIV slot %q: %w", s, err)
	}
	return slot, nil
}

func selectPCSCReader(query string) (pcsc.Reader, error) {
	readers, err := pcsc.Readers()
	if err != nil {
		return "", fmt.Errorf("pcsc list readers: %w", err)
	}
	if len(readers) == 0 {
		return "", errors.New("no PC/SC smart card readers found")
	}
	q := strings.TrimSpace(query)
	if q == "" {
		if len(readers) == 1 {
			return readers[0], nil
		}
		return "", fmt.Errorf("multiple PC/SC readers found (%d); select one with --reader", len(readers))
	}
	if idx, err := strconv.Atoi(q); err == nil && idx >= 0 && idx < len(readers) {
		return readers[idx], nil
	}
	lq := strings.ToLower(q)
	var matches []pcsc.Reader
	for _, r := range readers {
		if strings.Contains(strings.ToLower(string(r)), lq) {
			matches = append(matches, r)
		}
	}
	switch len(matches) {
	case 0:
		return "", fmt.Errorf("no PC/SC reader matching %q", q)
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("multiple PC/SC readers match %q; be more specific", q)
	}
}

func pivPINPrompt(reader pcsc.Reader) piv.PINPrompt {
	prompter := termio.NewPrompter()
	return func(_ context.Context, ref piv.Reference) ([]byte, error) {
		return prompter.Secret("PIV_PIN", fmt.Sprintf("PIV PIN (%s, %s): ", reader, ref))
	}
}

func openPIVSigner(ctx context.Context, readerQuery, slotSpec string) (cert *x509.Certificate, signer crypto.Signer, cleanup func(), err error) {
	slot, err := parsePIVSlot(slotSpec, "9c")
	if err != nil {
		return nil, nil, nil, err
	}
	reader, err := selectPCSCReader(readerQuery)
	if err != nil {
		return nil, nil, nil, err
	}
	conn, err := reader.Connect(ctx, pcsc.WithEndDisposition(pcsc.Reset), pcsc.WithCloseDisposition(pcsc.Reset))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("connect PIV reader %q: %w", reader, err)
	}
	tr := pcscTransport{conn: conn}

	cert, err = piv.Do(ctx, tr, func(c *piv.Card) (*x509.Certificate, error) {
		return c.Certificate(ctx, slot)
	})
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("read certificate from PIV slot %s: %w", slot, err)
	}

	s, err := piv.NewSigner(ctx, tr, slot, cert.PublicKey, piv.WithPIN(pivPINPrompt(reader)))
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("open PIV signer in slot %s: %w", slot, err)
	}
	return cert, s, func() {
		_ = s.Close()
		_ = conn.Close()
	}, nil
}

func openPIVDecrypter(ctx context.Context, readerQuery, slotSpec string) (cert *x509.Certificate, key any, cleanup func(), err error) {
	slot, err := parsePIVSlot(slotSpec, "9d")
	if err != nil {
		return nil, nil, nil, err
	}
	reader, err := selectPCSCReader(readerQuery)
	if err != nil {
		return nil, nil, nil, err
	}
	conn, err := reader.Connect(ctx, pcsc.WithEndDisposition(pcsc.Reset), pcsc.WithCloseDisposition(pcsc.Reset))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("connect PIV reader %q: %w", reader, err)
	}
	tr := pcscTransport{conn: conn}

	cert, err = piv.Do(ctx, tr, func(c *piv.Card) (*x509.Certificate, error) {
		return c.Certificate(ctx, slot)
	})
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("read certificate from PIV slot %s: %w", slot, err)
	}

	dec, err := piv.NewDecrypter(ctx, tr, slot, cert.PublicKey, piv.WithPIN(pivPINPrompt(reader)))
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("open PIV decrypter in slot %s: %w", slot, err)
	}
	return cert, &pivDecrypterAdapter{ctx: ctx, dec: dec}, func() {
		_ = dec.Close()
		_ = conn.Close()
	}, nil
}
