package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestStandardAES256AndAES128RoundTrip(t *testing.T) {
	fileID := []byte("0123456789abcdef")
	plain := []byte("Hello ISO 32000-2 encrypted PDF payload!")

	for _, tc := range []struct {
		name string
		alg  Algorithm
	}{
		{"AES-256 (V=5, R=6)", AES256},
		{"AES-128 (V=4, R=4)", AES128},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := NewStandardEncryptor(StandardOptions{
				UserPassword:  "user-secret",
				OwnerPassword: "owner-secret",
				Algorithm:     tc.alg,
				Permissions:   PermPrintHighRes | PermCopy,
			}, fileID)
			if err != nil {
				t.Fatalf("NewStandardEncryptor: %v", err)
			}
			defer enc.Clear()

			ct, err := enc.EncryptString(5, 0, plain)
			if err != nil {
				t.Fatalf("EncryptString: %v", err)
			}
			if bytes.Equal(ct, plain) {
				t.Fatal("ciphertext must not equal plaintext")
			}

			// Unlock with user password.
			decUser, err := OpenStandard(enc.EncryptDict(), fileID, "user-secret")
			if err != nil {
				t.Fatalf("OpenStandard user: %v", err)
			}
			defer decUser.Clear()
			if decUser.IsOwner() {
				t.Fatal("expected IsOwner=false for user password")
			}
			got, err := decUser.DecryptString(5, 0, ct)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("DecryptString user = %q (%v), want %q", got, err, plain)
			}

			// Unlock with owner password.
			decOwner, err := OpenStandard(enc.EncryptDict(), fileID, "owner-secret")
			if err != nil {
				t.Fatalf("OpenStandard owner: %v", err)
			}
			defer decOwner.Clear()
			if !decOwner.IsOwner() {
				t.Fatal("expected IsOwner=true for owner password")
			}
			got2, err := decOwner.DecryptString(5, 0, ct)
			if err != nil || !bytes.Equal(got2, plain) {
				t.Fatalf("DecryptString owner = %q (%v), want %q", got2, err, plain)
			}

			// Wrong password rejected.
			if _, err := OpenStandard(enc.EncryptDict(), fileID, "wrong"); !errors.Is(err, ErrIncorrectPassword) {
				t.Fatalf("wrong password err = %v, want ErrIncorrectPassword", err)
			}
		})
	}
}

func TestPublicKeyEncryptionWithCMS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "PDF Recipient"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	enc, err := NewPublicKeyEncryptor([]PublicKeyRecipient{{
		Certificate: cert,
		Permissions: PermPrintHighRes | PermCopy,
	}}, true)
	if err != nil {
		t.Fatalf("NewPublicKeyEncryptor: %v", err)
	}
	defer enc.Clear()

	plain := []byte("Confidential hardware-encrypted PDF stream")
	ct, err := enc.EncryptStream(3, 0, nil, plain)
	if err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}

	dec, err := OpenPublicKey(enc.EncryptDict(), cert, key)
	if err != nil {
		t.Fatalf("OpenPublicKey: %v", err)
	}
	defer dec.Clear()

	got, err := dec.DecryptStream(3, 0, nil, ct)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptStream = %q (%v), want %q", got, err, plain)
	}
}
