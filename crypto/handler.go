// Package crypto implements ISO 32000-2 §7.6 PDF encryption and decryption:
// Standard Password Security Handler (R=2/3 RC4, R=4 AES-128/RC4-128, R=5/6
// AES-256) and Public-Key Security Handler (Adobe.PubSec / adbe.pkcs7.s5)
// backed by smartcard-go/cms EnvelopedData.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/smartcard-go/pdf/syntax"
)

// ErrIncorrectPassword is returned when neither user nor owner password unlocks the PDF.
var ErrIncorrectPassword = errors.New("pdf/crypto: incorrect password or credentials")

// ErrUnsupportedEncryption is returned for unrecognized PDF security handlers or algorithms.
var ErrUnsupportedEncryption = errors.New("pdf/crypto: unsupported encryption parameters")

// Permissions is the 32-bit PDF access permission bitmask (ISO 32000-2 Table 24).
type Permissions int32

const (
	PermPrintLowRes  Permissions = 1 << 2  // bit 3
	PermModify       Permissions = 1 << 3  // bit 4
	PermCopy         Permissions = 1 << 4  // bit 5
	PermAnnotate     Permissions = 1 << 5  // bit 6
	PermFillForms    Permissions = 1 << 8  // bit 9
	PermExtractA11y  Permissions = 1 << 9  // bit 10
	PermAssemble     Permissions = 1 << 10 // bit 11
	PermPrintHighRes Permissions = 1 << 11 // bit 12

	// PermAll grants every standard PDF permission (ISO 32000-2 Table 24).
	PermAll Permissions = -4 // 0xFFFFFFFC (bits 1-2 zero, bits 3-12 and reserved upper bits 1)
)

// Normalize ensures reserved bits match ISO 32000-2 Table 24 (bits 1-2 must be 0,
// bits 7-8 and 13-32 must be 1).
func (p Permissions) Normalize() int32 {
	const reservedOnes = ^uint32(0x0F3F) // bits 7-8 (0xC0) and bits 13-32 (0xFFFFF000)
	v := (uint32(p) | reservedOnes) &^ uint32(0x03)
	return int32(v)
}

// Algorithm selects the cipher used when encrypting a new or rewritten PDF.
type Algorithm int

const (
	// AES256 selects PDF 2.0 / ISO 32000-2 Standard Security Handler V=5, R=6 (AES-256-CBC).
	AES256 Algorithm = iota
	// AES128 selects PDF 1.6/1.7 Standard Security Handler V=4, R=4 (AES-128-CBC).
	AES128
)

// SecurityHandler implements both syntax.Decryptor and syntax.Encryptor.
type SecurityHandler interface {
	syntax.Decryptor
	syntax.Encryptor
	Permissions() Permissions
	IsOwner() bool
	Clear()
}

// aesCBCEncrypt encrypts plain with AES-CBC + PKCS#7 padding and prepends a fresh 16-byte IV.
func aesCBCEncrypt(key, plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padLen := aes.BlockSize - (len(plain) % aes.BlockSize)
	padded := make([]byte, len(plain)+padLen)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	out := make([]byte, aes.BlockSize+len(padded))
	if _, err := rand.Read(out[:aes.BlockSize]); err != nil {
		return nil, fmt.Errorf("pdf/crypto: random IV: %w", err)
	}
	cipher.NewCBCEncrypter(blk, out[:aes.BlockSize]).CryptBlocks(out[aes.BlockSize:], padded)
	clear(padded)
	return out, nil
}

// aesCBCDecrypt splits the leading 16-byte IV, decrypts AES-CBC, and strips PKCS#7 padding.
func aesCBCDecrypt(key, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	if len(ciphertext) < 2*aes.BlockSize || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("pdf/crypto: invalid AES ciphertext length %d", len(ciphertext))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := ciphertext[:aes.BlockSize]
	ct := ciphertext[aes.BlockSize:]
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, ct)

	pad := int(plain[len(plain)-1])
	if pad < 1 || pad > aes.BlockSize || pad > len(plain) {
		clear(plain)
		return nil, errors.New("pdf/crypto: invalid PKCS#7 padding")
	}
	for i := len(plain) - pad; i < len(plain); i++ {
		if int(plain[i]) != pad {
			clear(plain)
			return nil, errors.New("pdf/crypto: corrupted PKCS#7 padding")
		}
	}
	return plain[:len(plain)-pad], nil
}

// isMetadataStream reports whether dict is an XMP /Type /Metadata stream.
func isMetadataStream(dict *syntax.Dict) bool {
	if dict == nil {
		return false
	}
	typ, ok := dict.GetAs[syntax.Name]("Type")
	return ok && typ == "Metadata"
}
