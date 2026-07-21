package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type TokenData struct {
	FileID   string
	ExpireAt time.Time
}

func GenerateToken(fileID, secret string, expireSecs int) string {
	expireAt := time.Now().Add(time.Duration(expireSecs) * time.Second).Unix()
	data := fileID + ":" + strconv.FormatInt(expireAt, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(data))
	sig := hex.EncodeToString(mac.Sum(nil))
	raw := data + ":" + sig
	return base64.URLEncoding.EncodeToString([]byte(raw))
}

func VerifyToken(token, secret string) (*TokenData, error) {
	raw, err := base64.URLEncoding.DecodeString(token)
	if err != nil {
		return nil, fmt.Errorf("invalid token encoding")
	}
	parts := strings.SplitN(string(raw), ":", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid token format")
	}
	fileID, expireStr, sig := parts[0], parts[1], parts[2]
	expireUnix, err := strconv.ParseInt(expireStr, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid token expiration")
	}
	data := fileID + ":" + expireStr
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(data))
	expectedSig := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return nil, fmt.Errorf("invalid token signature")
	}
	expireAt := time.Unix(expireUnix, 0)
	if time.Now().After(expireAt) {
		return nil, fmt.Errorf("token expired")
	}
	return &TokenData{FileID: fileID, ExpireAt: expireAt}, nil
}
