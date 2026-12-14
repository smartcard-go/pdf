package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/smartcard-go/pdf/syntax"
)

// standardPadding is the fixed 32-byte padding string from ISO 32000-2 §7.6.4.3.3.
var standardPadding = [32]byte{
	0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41,
	0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
	0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80,
	0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
}

// StandardOptions configures Standard Security Handler encryption.
type StandardOptions struct {
	UserPassword    string
	OwnerPassword   string // defaults to UserPassword if empty
	Algorithm       Algorithm
	Permissions     Permissions // defaults to PermAll if 0
	EncryptMetadata *bool       // defaults to true if nil
}

// StandardHandler implements ISO 32000-2 §7.6.4 Standard Password Security Handler
// supporting V=1/R=2 (RC4-40), V=2/R=3 (RC4-128), V=4/R=4 (AES-128 & RC4-128),
// V=5/R=5 (AES-256 ExtensionLevel 3), and V=5/R=6 (PDF 2.0 AES-256).
type StandardHandler struct {
	v, r            int
	keyLen          int // bytes: 5, 16, or 32
	cfm             syntax.Name // "V2", "AESV2", or "AESV3"
	encryptMetadata bool
	perms           Permissions
	isOwner         bool
	fileKey         []byte
	encryptDict     *syntax.Dict
}

// NewStandardEncryptor creates a StandardHandler ready to encrypt a PDF using
// AES-256 (V=5, R=6, default) or AES-128 (V=4, R=4). fileID is the first
// element of the trailer /ID array (required for R=4; generated if empty).
func NewStandardEncryptor(opts StandardOptions, fileID []byte) (*StandardHandler, error) {
	ownerPW := opts.OwnerPassword
	if ownerPW == "" {
		ownerPW = opts.UserPassword
	}
	perms := opts.Permissions
	if perms == 0 {
		perms = PermAll
	}
	pVal := perms.Normalize()
	encMeta := true
	if opts.EncryptMetadata != nil {
		encMeta = *opts.EncryptMetadata
	}

	switch opts.Algorithm {
	case AES256:
		return newStandardR6(opts.UserPassword, ownerPW, pVal, encMeta)
	case AES128:
		if len(fileID) == 0 {
			return nil, errors.New("pdf/crypto: AES-128 encryption requires non-empty trailer /ID")
		}
		return newStandardR4(opts.UserPassword, ownerPW, pVal, encMeta, fileID)
	default:
		return nil, fmt.Errorf("%w: algorithm %d", ErrUnsupportedEncryption, opts.Algorithm)
	}
}

// OpenStandard parses an /Encrypt dictionary for /Filter /Standard and authenticates
// password (trying owner password first, then user password).
func OpenStandard(encDict *syntax.Dict, fileID []byte, password string) (*StandardHandler, error) {
	if encDict == nil {
		return nil, errors.New("pdf/crypto: nil /Encrypt dictionary")
	}
	filter, _ := encDict.GetAs[syntax.Name]("Filter")
	if filter != "Standard" {
		return nil, fmt.Errorf("%w: filter %q is not Standard", ErrUnsupportedEncryption, filter)
	}
	vInt, _ := encDict.GetAs[syntax.Int]("V")
	rInt, _ := encDict.GetAs[syntax.Int]("R")
	pInt, _ := encDict.GetAs[syntax.Int]("P")
	v, r := int(vInt), int(rInt)
	p := int32(pInt)

	encMeta := true
	if em, ok := encDict.GetAs[syntax.Bool]("EncryptMetadata"); ok {
		encMeta = bool(em)
	}

	switch {
	case v == 5 && (r == 5 || r == 6):
		return openStandardR5R6(encDict, v, r, p, encMeta, password)
	case (v == 1 && r == 2) || (v == 2 && r == 3) || (v == 4 && r == 4):
		return openStandardR2R4(encDict, v, r, p, encMeta, fileID, password)
	default:
		return nil, fmt.Errorf("%w: Standard V=%d R=%d", ErrUnsupportedEncryption, v, r)
	}
}

func (h *StandardHandler) Permissions() Permissions { return h.perms }
func (h *StandardHandler) IsOwner() bool            { return h.isOwner }
func (h *StandardHandler) EncryptDict() *syntax.Dict {
	return h.encryptDict
}

// Clear wipes the file encryption key from memory.
func (h *StandardHandler) Clear() {
	if h != nil {
		clear(h.fileKey)
		h.fileKey = nil
	}
}

func (h *StandardHandler) objectKey(objNum, gen int, aesMode bool) []byte {
	if h.r >= 5 {
		return h.fileKey
	}
	var buf [32]byte
	n := copy(buf[:], h.fileKey)
	buf[n] = byte(objNum)
	buf[n+1] = byte(objNum >> 8)
	buf[n+2] = byte(objNum >> 16)
	buf[n+3] = byte(gen)
	buf[n+4] = byte(gen >> 8)
	n += 5
	if aesMode {
		copy(buf[n:], "sAlT")
		n += 4
	}
	sum := md5.Sum(buf[:n])
	klen := min(len(h.fileKey)+5, 16)
	out := make([]byte, klen)
	copy(out, sum[:klen])
	return out
}

func (h *StandardHandler) EncryptString(objNum, gen int, data []byte) ([]byte, error) {
	return h.encryptData(objNum, gen, data)
}

func (h *StandardHandler) DecryptString(objNum, gen int, data []byte) ([]byte, error) {
	return h.decryptData(objNum, gen, data)
}

func (h *StandardHandler) EncryptStream(objNum, gen int, dict *syntax.Dict, data []byte) ([]byte, error) {
	if !h.encryptMetadata && isMetadataStream(dict) {
		return bytes.Clone(data), nil
	}
	return h.encryptData(objNum, gen, data)
}

func (h *StandardHandler) DecryptStream(objNum, gen int, dict *syntax.Dict, data []byte) ([]byte, error) {
	if !h.encryptMetadata && isMetadataStream(dict) {
		return bytes.Clone(data), nil
	}
	return h.decryptData(objNum, gen, data)
}

func (h *StandardHandler) encryptData(objNum, gen int, data []byte) ([]byte, error) {
	switch h.cfm {
	case "AESV3":
		return aesCBCEncrypt(h.fileKey, data)
	case "AESV2":
		key := h.objectKey(objNum, gen, true)
		defer clear(key)
		return aesCBCEncrypt(key, data)
	case "V2":
		key := h.objectKey(objNum, gen, false)
		defer clear(key)
		return rc4Crypt(key, data)
	default:
		return nil, fmt.Errorf("%w: CFM %q", ErrUnsupportedEncryption, h.cfm)
	}
}

func (h *StandardHandler) decryptData(objNum, gen int, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	switch h.cfm {
	case "AESV3":
		return aesCBCDecrypt(h.fileKey, data)
	case "AESV2":
		key := h.objectKey(objNum, gen, true)
		defer clear(key)
		return aesCBCDecrypt(key, data)
	case "V2":
		key := h.objectKey(objNum, gen, false)
		defer clear(key)
		return rc4Crypt(key, data)
	default:
		return nil, fmt.Errorf("%w: CFM %q", ErrUnsupportedEncryption, h.cfm)
	}
}

func rc4Crypt(key, data []byte) ([]byte, error) {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out, nil
}

// --- ISO 32000-2 §7.6.4.3.4: V=5, R=6 (PDF 2.0 AES-256) & R=5 ---

func truncateUTF8Password(pw string) []byte {
	b := []byte(pw)
	if len(b) > 127 {
		b = b[:127]
	}
	return b
}

// computeHashR6 implements Algorithm 2.B (ISO 32000-2 §7.6.4.3.4).
func computeHashR6(password, salt, udata []byte) ([]byte, error) {
	h := sha256.New()
	h.Write(password)
	h.Write(salt)
	h.Write(udata)
	k := h.Sum(nil) // 32 bytes

	for round := 1; ; round++ {
		unitLen := len(password) + len(k) + len(udata)
		k1 := make([]byte, 0, 64*unitLen)
		for i := 0; i < 64; i++ {
			k1 = append(k1, password...)
			k1 = append(k1, k...)
			k1 = append(k1, udata...)
		}
		blk, err := aes.NewCipher(k[:16])
		if err != nil {
			return nil, err
		}
		e := make([]byte, len(k1))
		cipher.NewCBCEncrypter(blk, k[16:32]).CryptBlocks(e, k1)

		// E[0:16] interpreted as big-endian unsigned int mod 3.
		// Since 256 ≡ 1 (mod 3), bigEndian(E[0:16]) mod 3 == sum(E[0:16]) mod 3.
		sumMod3 := 0
		for i := 0; i < 16; i++ {
			sumMod3 += int(e[i])
		}
		switch sumMod3 % 3 {
		case 0:
			s := sha256.Sum256(e)
			k = s[:]
		case 1:
			s := sha512.Sum384(e)
			k = s[:]
		case 2:
			s := sha512.Sum512(e)
			k = s[:]
		}
		lastByte := int(e[len(e)-1])
		if round >= 64 && lastByte <= round-32 {
			break
		}
	}
	return bytes.Clone(k[:32]), nil
}

func computeHashR5(password, salt, udata []byte) []byte {
	h := sha256.New()
	h.Write(password)
	h.Write(salt)
	h.Write(udata)
	return h.Sum(nil)
}

func aes256CBCNoPadEncrypt(key, plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	var iv [aes.BlockSize]byte
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(blk, iv[:]).CryptBlocks(out, plain)
	return out, nil
}

func aes256CBCNoPadDecrypt(key, ct []byte) ([]byte, error) {
	if len(ct) != 32 {
		return nil, fmt.Errorf("pdf/crypto: expected 32-byte encrypted key, got %d", len(ct))
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	var iv [aes.BlockSize]byte
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv[:]).CryptBlocks(out, ct)
	return out, nil
}

func newStandardR6(userPW, ownerPW string, pVal int32, encMeta bool) (*StandardHandler, error) {
	fileKey := make([]byte, 32)
	if _, err := rand.Read(fileKey); err != nil {
		return nil, err
	}
	var salts [32]byte
	if _, err := rand.Read(salts[:]); err != nil {
		return nil, err
	}
	uValSalt, uKeySalt := salts[0:8], salts[8:16]
	oValSalt, oKeySalt := salts[16:24], salts[24:32]

	upw := truncateUTF8Password(userPW)
	opw := truncateUTF8Password(ownerPW)

	// Algorithm 8: U (48B) and UE (32B).
	uHash, err := computeHashR6(upw, uValSalt, nil)
	if err != nil {
		return nil, err
	}
	uVal := make([]byte, 48)
	copy(uVal[0:32], uHash)
	copy(uVal[32:40], uValSalt)
	copy(uVal[40:48], uKeySalt)

	uKey, err := computeHashR6(upw, uKeySalt, nil)
	if err != nil {
		return nil, err
	}
	defer clear(uKey)
	ueVal, err := aes256CBCNoPadEncrypt(uKey, fileKey)
	if err != nil {
		return nil, err
	}

	// Algorithm 9: O (48B) and OE (32B).
	oHash, err := computeHashR6(opw, oValSalt, uVal)
	if err != nil {
		return nil, err
	}
	oVal := make([]byte, 48)
	copy(oVal[0:32], oHash)
	copy(oVal[32:40], oValSalt)
	copy(oVal[40:48], oKeySalt)

	oKey, err := computeHashR6(opw, oKeySalt, uVal)
	if err != nil {
		return nil, err
	}
	defer clear(oKey)
	oeVal, err := aes256CBCNoPadEncrypt(oKey, fileKey)
	if err != nil {
		return nil, err
	}

	// Algorithm 10: Perms (16B AES-256-ECB).
	var permsPlain [16]byte
	binary.LittleEndian.PutUint32(permsPlain[0:4], uint32(pVal))
	permsPlain[4], permsPlain[5], permsPlain[6], permsPlain[7] = 0xFF, 0xFF, 0xFF, 0xFF
	if encMeta {
		permsPlain[8] = 'T'
	} else {
		permsPlain[8] = 'F'
	}
	permsPlain[9], permsPlain[10], permsPlain[11] = 'a', 'd', 'b'
	_, _ = rand.Read(permsPlain[12:16])

	blk, err := aes.NewCipher(fileKey)
	if err != nil {
		return nil, err
	}
	var permsEnc [16]byte
	blk.Encrypt(permsEnc[:], permsPlain[:])

	stdCF := syntax.NewDict()
	stdCF.Set("Type", syntax.Name("CryptFilter"))
	stdCF.Set("CFM", syntax.Name("AESV3"))
	stdCF.Set("AuthEvent", syntax.Name("DocOpen"))
	stdCF.Set("Length", syntax.Int(32))

	cf := syntax.NewDict()
	cf.Set("StdCF", stdCF)

	encDict := syntax.NewDict()
	encDict.Set("Filter", syntax.Name("Standard"))
	encDict.Set("V", syntax.Int(5))
	encDict.Set("R", syntax.Int(6))
	encDict.Set("Length", syntax.Int(256))
	encDict.Set("P", syntax.Int(pVal))
	encDict.Set("U", syntax.NewHexString(uVal))
	encDict.Set("O", syntax.NewHexString(oVal))
	encDict.Set("UE", syntax.NewHexString(ueVal))
	encDict.Set("OE", syntax.NewHexString(oeVal))
	encDict.Set("Perms", syntax.NewHexString(permsEnc[:]))
	encDict.Set("EncryptMetadata", syntax.Bool(encMeta))
	encDict.Set("CF", cf)
	encDict.Set("StmF", syntax.Name("StdCF"))
	encDict.Set("StrF", syntax.Name("StdCF"))

	return &StandardHandler{
		v:               5,
		r:               6,
		keyLen:          32,
		cfm:             "AESV3",
		encryptMetadata: encMeta,
		perms:           Permissions(pVal),
		isOwner:         true,
		fileKey:         fileKey,
		encryptDict:     encDict,
	}, nil
}

func openStandardR5R6(encDict *syntax.Dict, v, r int, p int32, encMeta bool, password string) (*StandardHandler, error) {
	uStr, ok1 := encDict.GetAs[syntax.String]("U")
	oStr, ok2 := encDict.GetAs[syntax.String]("O")
	ueStr, ok3 := encDict.GetAs[syntax.String]("UE")
	oeStr, ok4 := encDict.GetAs[syntax.String]("OE")
	if !ok1 || !ok2 || !ok3 || !ok4 || len(uStr.Bytes) < 48 || len(oStr.Bytes) < 48 {
		return nil, fmt.Errorf("%w: incomplete V=5 /Encrypt dictionary", ErrUnsupportedEncryption)
	}
	uVal := uStr.Bytes[:48]
	oVal := oStr.Bytes[:48]
	pw := truncateUTF8Password(password)

	hashFn := func(p, salt, udata []byte) ([]byte, error) {
		if r == 6 {
			return computeHashR6(p, salt, udata)
		}
		return computeHashR5(p, salt, udata), nil
	}

	var (
		fileKey []byte
		isOwner bool
	)

	// Try owner password first (ISO 32000-2 Algorithm 2.A).
	if oCheck, err := hashFn(pw, oVal[32:40], uVal); err == nil && subtle.ConstantTimeCompare(oCheck, oVal[:32]) == 1 {
		oKey, err := hashFn(pw, oVal[40:48], uVal)
		if err != nil {
			return nil, err
		}
		defer clear(oKey)
		fk, err := aes256CBCNoPadDecrypt(oKey, oeStr.Bytes)
		if err != nil {
			return nil, err
		}
		fileKey = fk
		isOwner = true
	} else if uCheck, err := hashFn(pw, uVal[32:40], nil); err == nil && subtle.ConstantTimeCompare(uCheck, uVal[:32]) == 1 {
		uKey, err := hashFn(pw, uVal[40:48], nil)
		if err != nil {
			return nil, err
		}
		defer clear(uKey)
		fk, err := aes256CBCNoPadDecrypt(uKey, ueStr.Bytes)
		if err != nil {
			return nil, err
		}
		fileKey = fk
		isOwner = false
	} else {
		return nil, ErrIncorrectPassword
	}

	// Verify /Perms integrity block if present (ISO 32000-2 §7.6.4.3.3 step 4).
	if permsStr, ok := encDict.GetAs[syntax.String]("Perms"); ok && len(permsStr.Bytes) == 16 {
		blk, err := aes.NewCipher(fileKey)
		if err != nil {
			clear(fileKey)
			return nil, err
		}
		var dec [16]byte
		blk.Decrypt(dec[:], permsStr.Bytes)
		if dec[9] != 'a' || dec[10] != 'd' || dec[11] != 'b' {
			clear(fileKey)
			return nil, errors.New("pdf/crypto: /Perms integrity check failed")
		}
		decP := int32(binary.LittleEndian.Uint32(dec[0:4]))
		if decP != p {
			clear(fileKey)
			return nil, errors.New("pdf/crypto: /Perms permission mismatch")
		}
	}

	return &StandardHandler{
		v:               v,
		r:               r,
		keyLen:          32,
		cfm:             "AESV3",
		encryptMetadata: encMeta,
		perms:           Permissions(p),
		isOwner:         isOwner,
		fileKey:         fileKey,
		encryptDict:     encDict.Clone().(*syntax.Dict),
	}, nil
}

// --- ISO 32000-2 §7.6.4.3.3: V=1..4, R=2..4 (RC4-40/128 & AES-128) ---

func padPasswordR2R4(pw string) [32]byte {
	var out [32]byte
	n := copy(out[:], pw)
	copy(out[n:], standardPadding[:])
	return out
}

func computeOwnerKeyR2R4(ownerPW string, r, keyLen int) []byte {
	padded := padPasswordR2R4(ownerPW)
	sum := md5.Sum(padded[:])
	if r >= 3 {
		for i := 0; i < 50; i++ {
			sum = md5.Sum(sum[:])
		}
	}
	return bytes.Clone(sum[:keyLen])
}

func computeOValueR2R4(ownerPW, userPW string, r, keyLen int) ([]byte, error) {
	if ownerPW == "" {
		ownerPW = userPW
	}
	okey := computeOwnerKeyR2R4(ownerPW, r, keyLen)
	defer clear(okey)

	upad := padPasswordR2R4(userPW)
	val, err := rc4Crypt(okey, upad[:])
	if err != nil {
		return nil, err
	}
	if r >= 3 {
		var tmp [16]byte
		for i := 1; i <= 19; i++ {
			for k := 0; k < keyLen; k++ {
				tmp[k] = okey[k] ^ byte(i)
			}
			val, err = rc4Crypt(tmp[:keyLen], val)
			if err != nil {
				return nil, err
			}
		}
	}
	return val, nil
}

func computeFileKeyR2R4(userPW string, oVal []byte, pVal int32, fileID []byte, r, keyLen int, encMeta bool) []byte {
	upad := padPasswordR2R4(userPW)
	h := md5.New()
	h.Write(upad[:])
	h.Write(oVal)
	var pBytes [4]byte
	binary.LittleEndian.PutUint32(pBytes[:], uint32(pVal))
	h.Write(pBytes[:])
	h.Write(fileID)
	if r >= 4 && !encMeta {
		h.Write([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	}
	sum := h.Sum(nil)
	if r >= 3 {
		for i := 0; i < 50; i++ {
			s := md5.Sum(sum[:keyLen])
			sum = s[:]
		}
	}
	return bytes.Clone(sum[:keyLen])
}

func computeUValueR2R4(fileKey, fileID []byte, r int) ([]byte, error) {
	if r == 2 {
		return rc4Crypt(fileKey, standardPadding[:])
	}
	h := md5.New()
	h.Write(standardPadding[:])
	h.Write(fileID)
	val, err := rc4Crypt(fileKey, h.Sum(nil))
	if err != nil {
		return nil, err
	}
	var tmp [16]byte
	for i := 1; i <= 19; i++ {
		for k := range fileKey {
			tmp[k] = fileKey[k] ^ byte(i)
		}
		val, err = rc4Crypt(tmp[:len(fileKey)], val)
		if err != nil {
			return nil, err
		}
	}
	out := make([]byte, 32)
	copy(out[:16], val)
	_, _ = rand.Read(out[16:])
	return out, nil
}

func newStandardR4(userPW, ownerPW string, pVal int32, encMeta bool, fileID []byte) (*StandardHandler, error) {
	oVal, err := computeOValueR2R4(ownerPW, userPW, 4, 16)
	if err != nil {
		return nil, err
	}
	fileKey := computeFileKeyR2R4(userPW, oVal, pVal, fileID, 4, 16, encMeta)
	uVal, err := computeUValueR2R4(fileKey, fileID, 4)
	if err != nil {
		clear(fileKey)
		return nil, err
	}

	stdCF := syntax.NewDict()
	stdCF.Set("Type", syntax.Name("CryptFilter"))
	stdCF.Set("CFM", syntax.Name("AESV2"))
	stdCF.Set("AuthEvent", syntax.Name("DocOpen"))
	stdCF.Set("Length", syntax.Int(16))

	cf := syntax.NewDict()
	cf.Set("StdCF", stdCF)

	encDict := syntax.NewDict()
	encDict.Set("Filter", syntax.Name("Standard"))
	encDict.Set("V", syntax.Int(4))
	encDict.Set("R", syntax.Int(4))
	encDict.Set("Length", syntax.Int(128))
	encDict.Set("P", syntax.Int(pVal))
	encDict.Set("O", syntax.NewHexString(oVal))
	encDict.Set("U", syntax.NewHexString(uVal))
	encDict.Set("EncryptMetadata", syntax.Bool(encMeta))
	encDict.Set("CF", cf)
	encDict.Set("StmF", syntax.Name("StdCF"))
	encDict.Set("StrF", syntax.Name("StdCF"))

	return &StandardHandler{
		v:               4,
		r:               4,
		keyLen:          16,
		cfm:             "AESV2",
		encryptMetadata: encMeta,
		perms:           Permissions(pVal),
		isOwner:         true,
		fileKey:         fileKey,
		encryptDict:     encDict,
	}, nil
}

func openStandardR2R4(encDict *syntax.Dict, v, r int, p int32, encMeta bool, fileID []byte, password string) (*StandardHandler, error) {
	oStr, ok1 := encDict.GetAs[syntax.String]("O")
	uStr, ok2 := encDict.GetAs[syntax.String]("U")
	if !ok1 || !ok2 || len(oStr.Bytes) < 32 || len(uStr.Bytes) < 32 {
		return nil, fmt.Errorf("%w: incomplete R=%d /Encrypt dictionary", ErrUnsupportedEncryption, r)
	}
	keyLen := 5
	if v >= 2 {
		if l, ok := encDict.GetAs[syntax.Int]("Length"); ok && l >= 40 && l <= 128 && l%8 == 0 {
			keyLen = int(l) / 8
		} else {
			keyLen = 16
		}
	}

	cfm := syntax.Name("V2")
	if v == 4 {
		if cfDict, ok := encDict.GetAs[*syntax.Dict]("CF"); ok {
			stmF, _ := encDict.GetAs[syntax.Name]("StmF")
			if stmF == "" {
				stmF = "StdCF"
			}
			if sub, ok := cfDict.GetAs[*syntax.Dict](stmF); ok {
				if m, ok := sub.GetAs[syntax.Name]("CFM"); ok && m != "" {
					cfm = m
				}
			}
		}
	}

	checkUser := func(pw string) ([]byte, bool) {
		fk := computeFileKeyR2R4(pw, oStr.Bytes[:32], p, fileID, r, keyLen, encMeta)
		uCalc, err := computeUValueR2R4(fk, fileID, r)
		if err != nil {
			clear(fk)
			return nil, false
		}
		cmpLen := 32
		if r >= 3 {
			cmpLen = 16
		}
		if subtle.ConstantTimeCompare(uCalc[:cmpLen], uStr.Bytes[:cmpLen]) == 1 {
			return fk, true
		}
		clear(fk)
		return nil, false
	}

	// Try password as owner password first by recovering user password from /O.
	okey := computeOwnerKeyR2R4(password, r, keyLen)
	defer clear(okey)
	recovered := bytes.Clone(oStr.Bytes[:32])
	var err error
	if r == 2 {
		recovered, err = rc4Crypt(okey, recovered)
	} else {
		var tmp [16]byte
		for i := 19; i >= 0; i-- {
			for k := 0; k < keyLen; k++ {
				tmp[k] = okey[k] ^ byte(i)
			}
			recovered, err = rc4Crypt(tmp[:keyLen], recovered)
			if err != nil {
				break
			}
		}
	}
	if err == nil {
		if fk, ok := checkUser(string(recovered)); ok {
			clear(recovered)
			return &StandardHandler{
				v: v, r: r, keyLen: keyLen, cfm: cfm,
				encryptMetadata: encMeta, perms: Permissions(p),
				isOwner: true, fileKey: fk, encryptDict: encDict.Clone().(*syntax.Dict),
			}, nil
		}
	}
	clear(recovered)

	// Try password directly as user password.
	if fk, ok := checkUser(password); ok {
		return &StandardHandler{
			v: v, r: r, keyLen: keyLen, cfm: cfm,
			encryptMetadata: encMeta, perms: Permissions(p),
			isOwner: false, fileKey: fk, encryptDict: encDict.Clone().(*syntax.Dict),
		}, nil
	}
	return nil, ErrIncorrectPassword
}
