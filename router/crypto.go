// pkg/router/crypto.go
package router

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"unicode/utf8"
)

// encryptPassword replicates the password encryption logic from the Python script.
func encryptPassword(pwd, key, encoding string) string {
	// Measure and pad using rune (character) count, not bytes.
	passLen := utf8.RuneCountInString(pwd)
	keyLen := utf8.RuneCountInString(key)

	maxLen := passLen
	if keyLen > maxLen {
		maxLen = keyLen
	}

	for utf8.RuneCountInString(pwd) < maxLen {
		pwd += string(routerConfigPadChar)
	}
	for utf8.RuneCountInString(key) < maxLen {
		key += string(routerConfigPadChar)
	}

	// The rest of the logic already operated on runes, so it is correct.
	var result strings.Builder
	encodingRunes := []rune(encoding)
	pwdRunes := []rune(pwd)
	keyRunes := []rune(key)

	for i := 0; i < maxLen; i++ {
		index := (pwdRunes[i] ^ keyRunes[i]) % int32(len(encodingRunes))
		result.WriteRune(encodingRunes[index])
	}

	return result.String()
}

// rsaEncrypt encrypts data using the router's public RSA key.
func rsaEncrypt(data string, n *big.Int, e int) (string, error) {
	pubKey := &rsa.PublicKey{
		N: n,
		E: e,
	}
	encryptedBytes, err := rsa.EncryptPKCS1v15(rand.Reader, pubKey, []byte(data))
	if err != nil {
		return "", fmt.Errorf("rsa encryption failed: %w", err)
	}
	return hex.EncodeToString(encryptedBytes), nil
}
