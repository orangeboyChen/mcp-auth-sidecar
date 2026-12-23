package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	bcryptHash   = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)
	bearerToken  = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)
	opaqueValue  = regexp.MustCompile(`^[a-zA-Z0-9_-]{43}$`)
	pkceVerifier = regexp.MustCompile(`^[a-zA-Z0-9._~-]{43,128}$`)
)

func randomValue() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func digestBytes(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}
func digest(s string) string { return hex.EncodeToString(digestBytes(s)) }
func equalSecret(a, b string) bool {
	return subtle.ConstantTimeCompare(digestBytes(a), digestBytes(b)) == 1
}
func challenge(s string) string { return base64.RawURLEncoding.EncodeToString(digestBytes(s)) }

func validState(state string) bool {
	return state != "" && len(state) <= 1024 && !strings.ContainsFunc(state, func(r rune) bool {
		return r < ' ' || r > '~'
	})
}
