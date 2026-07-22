package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

type ssoClaims struct {
	UserID   int64  `json:"user_id"`
	Username string `json:"username"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

func ParseRSAPublicKey(pemStr string) (*rsa.PublicKey, error) {
	pemStr = strings.ReplaceAll(pemStr, `\n`, "\n")
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("not an RSA public key")
	}
	return rsaPub, nil
}

func verifyRS256Token(tokenStr string, pub *rsa.PublicKey, issuer string) (*ssoClaims, error) {
	t, err := jwt.ParseWithClaims(tokenStr, &ssoClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return pub, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := t.Claims.(*ssoClaims)
	if !ok || !t.Valid {
		return nil, errors.New("invalid token")
	}
	if claims.ExpiresAt != nil && claims.ExpiresAt.Before(time.Now()) {
		return nil, errors.New("token expired")
	}
	if issuer != "" && claims.Issuer != issuer {
		return nil, errors.New("invalid issuer")
	}
	return claims, nil
}

func (s *Server) buildSSOLoginURL(c *gin.Context) string {
	scheme := "http"
	if fwd := c.GetHeader("X-Forwarded-Proto"); fwd == "https" {
		scheme = "https"
	} else if c.Request.TLS != nil {
		scheme = "https"
	}
	callbackURL := fmt.Sprintf("%s://%s/sso/v", scheme, c.Request.Host)
	issuer := strings.TrimRight(s.cfg.SSOIssuer, "/")
	return fmt.Sprintf("%s/login?redirect=%s", issuer, callbackURL)
}

func (s *Server) handleSSOCallback(c *gin.Context) {
	tokenStr := c.Query("token")
	if tokenStr == "" {
		c.HTML(http.StatusBadRequest, "error.html", gin.H{
			"Title":   "SSO 登录失败",
			"Message": "缺少 token 参数",
		})
		return
	}

	if s.cfg.SSOPublicKey == "" {
		c.HTML(http.StatusInternalServerError, "error.html", gin.H{
			"Title":   "SSO 配置错误",
			"Message": "未配置 SSO 公钥，请在 config.json 中设置 sso_public_key",
		})
		return
	}

	pubKey, err := ParseRSAPublicKey(s.cfg.SSOPublicKey)
	if err != nil {
		c.HTML(http.StatusInternalServerError, "error.html", gin.H{
			"Title":   "SSO 配置错误",
			"Message": "公钥解析失败: " + err.Error(),
		})
		return
	}

	claims, err := verifyRS256Token(tokenStr, pubKey, s.cfg.SSOIssuer)
	if err != nil {
		c.HTML(http.StatusUnauthorized, "error.html", gin.H{
			"Title":   "SSO 登录失败",
			"Message": "Token 验证失败: " + err.Error(),
		})
		return
	}

	if claims.Role != "admin" {
		c.HTML(http.StatusForbidden, "error.html", gin.H{
			"Title":   "权限不足",
			"Message": "仅管理员可登录管理后台",
		})
		return
	}

	if s.cfg.SSOAdminEmail != "" && claims.Email != s.cfg.SSOAdminEmail {
		c.HTML(http.StatusForbidden, "error.html", gin.H{
			"Title":   "权限不足",
			"Message": fmt.Sprintf("当前账户 %s 无权访问管理后台", claims.Email),
		})
		return
	}

	sessionToken := generateSessionToken(s.cfg.CurrentAdminUser(), s.cfg.TokenSecret)
	c.SetCookie("admin_session", sessionToken, 86400, "/", "", false, true)
	redirectOK(c, "/admin/")
}
