package gokhttp_cookiejar

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" //nolint:gosec // only to read files of v0.3.0
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/vmihailenco/msgpack/v5"
)

// A file starts with fileMagic and how the rest is stored. Those are part of what the
// encryption protects. Files of v0.3.0 and before have neither.
const (
	fileMagic       = "gOkJar2\x00"
	modePlain  byte = 0
	modeAESGCM byte = 1
)

var (
	// ErrWrongKey means that the file was encrypted with another key, or was changed.
	ErrWrongKey = errors.New("the cookie file can't be decrypted: wrong key, or the file was changed")
	// ErrNotEncrypted means that the jar has a key and the file is not encrypted.
	ErrNotEncrypted = errors.New("the cookie file is not encrypted, but there is a key")
	// ErrEncrypted means that the file is encrypted and the jar has no key.
	ErrEncrypted = errors.New("the cookie file is encrypted, and there is no key")
	errDamaged   = errors.New("the cookie file is damaged")
)

func isCurrent(data []byte) bool { return bytes.HasPrefix(data, []byte(fileMagic)) }

func encode(cookies []storedCookie, key string) ([]byte, error) {
	content, err := msgpack.Marshal(cookies)
	if err != nil {
		return nil, fmt.Errorf("msgpack.Marshal: %w", err)
	}
	if key == "" {
		return append(append([]byte(fileMagic), modePlain), content...), nil
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	header := append([]byte(fileMagic), modeAESGCM)
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("rand.Read: %w", err)
	}
	return aead.Seal(append(bytes.Clone(header), nonce...), nonce, content, header), nil
}

func decode(data []byte, key string) ([]storedCookie, error) {
	headerSize := len(fileMagic) + 1
	if len(data) < headerSize {
		return nil, errDamaged
	}
	header, content := data[:headerSize], data[headerSize:]
	switch mode := header[len(fileMagic)]; {
	case mode == modePlain && key != "":
		return nil, ErrNotEncrypted
	case mode == modeAESGCM && key == "":
		return nil, ErrEncrypted
	case mode == modeAESGCM:
		aead, err := newAEAD(key)
		if err != nil {
			return nil, err
		}
		if len(content) < aead.NonceSize() {
			return nil, errDamaged
		}
		if content, err = aead.Open(nil, content[:aead.NonceSize()], content[aead.NonceSize():], header); err != nil {
			return nil, ErrWrongKey
		}
	case mode != modePlain:
		return nil, fmt.Errorf("the cookie file is of a newer version (%d)", mode)
	}
	cookies, err := decodeList[storedCookie](msgpack.NewDecoder(bytes.NewReader(content)), len(content))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDamaged, err)
	}
	return cookies, nil
}

// decodeList reads a list one by one. msgpack makes room for as many as the file says there
// are, which can be billions in a damaged file of a few bytes.
func decodeList[T any](decoder *msgpack.Decoder, fileSize int) ([]T, error) {
	count, err := decoder.DecodeArrayLen()
	if err != nil {
		return nil, err
	}
	if count > fileSize { // each takes a byte at least
		return nil, errDamaged
	}
	var list []T
	for i := 0; i < count; i++ {
		var entry T
		if err = decoder.Decode(&entry); err != nil {
			return nil, err
		}
		list = append(list, entry)
	}
	return list, nil
}

func newAEAD(key string) (cipher.AEAD, error) {
	hash := sha256.Sum256([]byte(key))
	block, err := aes.NewCipher(hash[:])
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher.NewGCM: %w", err)
	}
	return aead, nil
}

// loadLegacy loads a file of v0.3.0 or before. It only has names and values, by the URL that
// set them, so its cookies go back to that host and path, as they did then. The next Save
// writes the current format.
func (j *CookieJarWrapper) loadLegacy(data []byte) error {
	if j.encryptionKey != "" {
		var err error
		if data, err = decryptLegacy(data, j.encryptionKey); err != nil {
			return err
		}
	}
	decoder := msgpack.NewDecoder(bytes.NewReader(data))
	count, err := decoder.DecodeMapLen()
	if err != nil || count > len(data) {
		return errDamaged
	}
	found := map[*url.URL][]*http.Cookie{}
	for i := 0; i < count; i++ {
		address, err := decoder.DecodeString()
		if err != nil {
			return fmt.Errorf("%w: %w", errDamaged, err)
		}
		u, err := url.Parse(address)
		if err != nil {
			return fmt.Errorf("%w: %w", errDamaged, err)
		}
		cookies, err := decodeList[struct{ Name, Value string }](decoder, len(data))
		if err != nil {
			return fmt.Errorf("%w: %w", errDamaged, err)
		}
		for _, cookie := range cookies {
			found[u] = append(found[u], &http.Cookie{Name: cookie.Name, Value: cookie.Value}) //nolint:gosec // an old file doesn't say more
		}
	}
	for u, cookies := range found {
		j.SetCookies(u, cookies)
	}
	return nil
}

// decryptLegacy undoes AES-CBC with PKCS7 padding, and an IV that was made from the key.
func decryptLegacy(data []byte, key string) ([]byte, error) {
	if len(data)%aes.BlockSize != 0 {
		return nil, ErrWrongKey
	}
	hash, iv := sha256.Sum256([]byte(key)), md5.Sum([]byte(key)) //nolint:gosec // that is how it was
	block, err := aes.NewCipher(hash[:])
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	result := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(result, data)
	padding := int(result[len(result)-1])
	if padding == 0 || padding > aes.BlockSize {
		return nil, ErrWrongKey
	}
	return result[:len(result)-padding], nil
}

// replaceFile writes a new file next to the old one and then gives it its name.
func replaceFile(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp") // only the user can read it
	if err != nil {
		return fmt.Errorf("os.CreateTemp: %w", err)
	}
	defer func() { _ = os.Remove(file.Name()) }() // gone already when all went well
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", file.Name(), err)
	}
	// On Windows a virus scanner can have a new file open for a moment.
	for pause := 20 * time.Millisecond; ; pause *= 2 {
		if err = os.Rename(file.Name(), path); err == nil {
			return nil
		}
		if pause > 2*time.Second || os.IsNotExist(err) {
			return fmt.Errorf("os.Rename: %w", err)
		}
		time.Sleep(pause)
	}
}
