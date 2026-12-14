package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/pdf/syntax"
)

// PublicKeyRecipient specifies one X.509 recipient certificate and its permissions
// for ISO 32000-2 §7.6.5 Public-Key Security Handler (Adobe.PubSec / adbe.pkcs7.s5).
type PublicKeyRecipient struct {
	Certificate *x509.Certificate
	Permissions Permissions // defaults to PermAll if 0
}

// PublicKeyHandler implements ISO 32000-2 §7.6.5 public-key PDF encryption
// (V=5 / AES-256 / adbe.pkcs7.s5) backed by smartcard-go/cms EnvelopedData.
// Decryption works with any crypto.Decrypter (software RSA/ECDH or hardware PIV/PKCS#11).
type PublicKeyHandler struct {
	encryptMetadata bool
	perms           Permissions
	fileKey         []byte
	encryptDict     *syntax.Dict
}

// NewPublicKeyEncryptor encrypts a PDF to one or more X.509 recipient
// certificates using AES-256-CBC (ISO 32000-2 §7.6.5, SubFilter /adbe.pkcs7.s5).
func NewPublicKeyEncryptor(recipients []PublicKeyRecipient, encryptMetadata bool) (*PublicKeyHandler, error) {
	if len(recipients) == 0 {
		return nil, errors.New("pdf/crypto: at least one recipient certificate is required")
	}

	var seed [20]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	defer clear(seed[:])

	envelopes := make([][]byte, 0, len(recipients))
	recipArr := syntax.NewArray()

	for i, r := range recipients {
		if r.Certificate == nil {
			return nil, fmt.Errorf("pdf/crypto: recipient %d has nil certificate", i)
		}
		perms := r.Permissions
		if perms == 0 {
			perms = PermAll
		}
		var plain [24]byte
		copy(plain[:20], seed[:])
		binary.BigEndian.PutUint32(plain[20:24], uint32(perms.Normalize()))

		env, err := cms.Encrypt(plain[:], []*x509.Certificate{r.Certificate}, cms.EncryptOptions{
			Cipher: cms.AES256CBC,
		})
		clear(plain[:])
		if err != nil {
			return nil, fmt.Errorf("pdf/crypto: CMS encrypt for recipient %d: %w", i, err)
		}
		envelopes = append(envelopes, env)
		recipArr.Append(syntax.NewHexString(env))
	}

	// ISO 32000-2 §7.6.5.2 (AES-256): key = SHA-256(seed || envelopes... [|| 0xFFFFFFFF if !encryptMetadata]).
	h := sha256.New()
	h.Write(seed[:])
	for _, env := range envelopes {
		h.Write(env)
	}
	if !encryptMetadata {
		h.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	}
	fileKey := h.Sum(nil)

	defCF := syntax.NewDict()
	defCF.Set("Type", syntax.Name("CryptFilter"))
	defCF.Set("CFM", syntax.Name("AESV3"))
	defCF.Set("AuthEvent", syntax.Name("DocOpen"))
	defCF.Set("Length", syntax.Int(32))
	defCF.Set("Recipients", recipArr)
	defCF.Set("EncryptMetadata", syntax.Bool(encryptMetadata))

	cf := syntax.NewDict()
	cf.Set("DefaultCryptFilter", defCF)

	encDict := syntax.NewDict()
	encDict.Set("Filter", syntax.Name("Adobe.PubSec"))
	encDict.Set("SubFilter", syntax.Name("adbe.pkcs7.s5"))
	encDict.Set("V", syntax.Int(5))
	encDict.Set("Length", syntax.Int(256))
	encDict.Set("CF", cf)
	encDict.Set("StmF", syntax.Name("DefaultCryptFilter"))
	encDict.Set("StrF", syntax.Name("DefaultCryptFilter"))

	return &PublicKeyHandler{
		encryptMetadata: encryptMetadata,
		perms:           PermAll,
		fileKey:         fileKey,
		encryptDict:     encDict,
	}, nil
}

// OpenPublicKey decrypts an Adobe.PubSec / adbe.pkcs7.s5 /Encrypt dictionary
// using cert and key (any crypto.Decrypter or cms.KeyAgreement, including *piv.Decrypter).
func OpenPublicKey(encDict *syntax.Dict, cert *x509.Certificate, key any) (*PublicKeyHandler, error) {
	if encDict == nil {
		return nil, errors.New("pdf/crypto: nil /Encrypt dictionary")
	}
	filter, _ := encDict.GetAs[syntax.Name]("Filter")
	if filter != "Adobe.PubSec" {
		return nil, fmt.Errorf("%w: filter %q is not Adobe.PubSec", ErrUnsupportedEncryption, filter)
	}
	cfDict, ok := encDict.GetAs[*syntax.Dict]("CF")
	if !ok {
		return nil, fmt.Errorf("%w: missing /CF dictionary", ErrUnsupportedEncryption)
	}
	cfName, _ := encDict.GetAs[syntax.Name]("StmF")
	if cfName == "" {
		cfName = "DefaultCryptFilter"
	}
	defCF, ok := cfDict.GetAs[*syntax.Dict](cfName)
	if !ok {
		return nil, fmt.Errorf("%w: missing crypt filter /%s", ErrUnsupportedEncryption, cfName)
	}
	recipArr, ok := defCF.GetAs[*syntax.Array]("Recipients")
	if !ok || recipArr.Len() == 0 {
		return nil, fmt.Errorf("%w: missing /Recipients array", ErrUnsupportedEncryption)
	}

	encMeta := true
	if em, ok := defCF.GetAs[syntax.Bool]("EncryptMetadata"); ok {
		encMeta = bool(em)
	}

	var (
		envelopes [][]byte
		seed      []byte
		perms     Permissions
		matched   bool
	)
	for i := 0; i < recipArr.Len(); i++ {
		s, ok := recipArr.AtAs[syntax.String](i)
		if !ok {
			continue
		}
		envelopes = append(envelopes, s.Bytes)
		if matched {
			continue
		}
		plain, err := decryptEnvelope(s.Bytes, cert, key)
		if err == nil && len(plain) >= 24 {
			seed = bytes.Clone(plain[:20])
			perms = Permissions(int32(binary.BigEndian.Uint32(plain[20:24])))
			clear(plain)
			matched = true
		}
	}
	if !matched {
		return nil, ErrIncorrectPassword
	}
	defer clear(seed)

	h := sha256.New()
	h.Write(seed)
	for _, env := range envelopes {
		h.Write(env)
	}
	if !encMeta {
		h.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	}
	fileKey := h.Sum(nil)

	return &PublicKeyHandler{
		encryptMetadata: encMeta,
		perms:           perms,
		fileKey:         fileKey,
		encryptDict:     encDict.Clone().(*syntax.Dict),
	}, nil
}

func decryptEnvelope(der []byte, cert *x509.Certificate, key any) ([]byte, error) {
	env, err := cms.ParseEnveloped(der)
	if err != nil {
		return nil, err
	}
	return env.Decrypt(cert, key)
}

func (h *PublicKeyHandler) Permissions() Permissions  { return h.perms }
func (h *PublicKeyHandler) IsOwner() bool             { return true }
func (h *PublicKeyHandler) EncryptDict() *syntax.Dict { return h.encryptDict }

func (h *PublicKeyHandler) Clear() {
	if h != nil {
		clear(h.fileKey)
		h.fileKey = nil
	}
}

func (h *PublicKeyHandler) EncryptString(_, _ int, data []byte) ([]byte, error) {
	return aesCBCEncrypt(h.fileKey, data)
}

func (h *PublicKeyHandler) DecryptString(_, _ int, data []byte) ([]byte, error) {
	return aesCBCDecrypt(h.fileKey, data)
}

func (h *PublicKeyHandler) EncryptStream(_, _ int, dict *syntax.Dict, data []byte) ([]byte, error) {
	if !h.encryptMetadata && isMetadataStream(dict) {
		return bytes.Clone(data), nil
	}
	return aesCBCEncrypt(h.fileKey, data)
}

func (h *PublicKeyHandler) DecryptStream(_, _ int, dict *syntax.Dict, data []byte) ([]byte, error) {
	if !h.encryptMetadata && isMetadataStream(dict) {
		return bytes.Clone(data), nil
	}
	return aesCBCDecrypt(h.fileKey, data)
}
