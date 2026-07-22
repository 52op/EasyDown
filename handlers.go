package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

type DownloadPageData struct {
	File     *FileRecord
	HasError bool
	Token    string
	NeedsPwd bool
}

func generateSessionToken(username, secret string) string {
	expiry := time.Now().Add(24 * time.Hour).Unix()
	data := username + ":" + strconv.FormatInt(expiry, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(data))
	sig := fmt.Sprintf("%x", mac.Sum(nil))
	return base64.URLEncoding.EncodeToString([]byte(data + ":" + sig))
}

func verifySessionToken(token, user string, secret string) bool {
	raw, err := base64.URLEncoding.DecodeString(token)
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(raw), ":", 3)
	if len(parts) != 3 {
		return false
	}
	if parts[0] != user {
		return false
	}
	expiry, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() > expiry {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0] + ":" + parts[1]))
	expected := fmt.Sprintf("%x", mac.Sum(nil))
	return hmac.Equal([]byte(parts[2]), []byte(expected))
}

func adminAuth(cfg *AppConfig) gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		if path == "/admin/login" || path == "/admin/logout" {
			c.Next()
			return
		}
		token, err := c.Cookie("admin_session")
		if err != nil || !verifySessionToken(token, cfg.CurrentAdminUser(), cfg.TokenSecret) {
			if c.Request.Method == "GET" {
				data := gin.H{}
				if cfg.AuthMode == "sso" && cfg.SSOIssuer != "" {
					scheme := "http"
					if fwd := c.GetHeader("X-Forwarded-Proto"); fwd == "https" {
						scheme = "https"
					} else if c.Request.TLS != nil {
						scheme = "https"
					}
					cb := fmt.Sprintf("%s://%s/sso/v", scheme, c.Request.Host)
					issuer := strings.TrimRight(cfg.SSOIssuer, "/")
					data["SSOLoginURL"] = fmt.Sprintf("%s/login?redirect=%s", issuer, cb)
					data["AuthMode"] = "sso"
				}
				c.HTML(http.StatusOK, "admin_login.html", data)
				c.Abort()
				return
			}
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}

func (s *Server) handleAdminLogin(c *gin.Context) {
	if c.Request.Method == "GET" {
		data := gin.H{}
		if s.cfg.AuthMode == "sso" && s.cfg.SSOIssuer != "" {
			data["SSOLoginURL"] = s.buildSSOLoginURL(c)
			data["AuthMode"] = "sso"
		}
		c.HTML(http.StatusOK, "admin_login.html", data)
		return
	}
	if s.cfg.AuthMode == "sso" {
		c.HTML(http.StatusOK, "admin_login.html", gin.H{"Error": "当前为 SSO 模式，请通过统一认证登录", "SSOLoginURL": s.buildSSOLoginURL(c), "AuthMode": "sso"})
		return
	}
	username := c.PostForm("username")
	password := c.PostForm("password")
	if username == s.cfg.CurrentAdminUser() && s.cfg.VerifyPassword(password) {
		token := generateSessionToken(username, s.cfg.TokenSecret)
		c.SetCookie("admin_session", token, 86400, "/", "", false, true)
		redirectOK(c, "/admin/")
		return
	}
	c.HTML(http.StatusOK, "admin_login.html", gin.H{"Error": "用户名或密码错误"})
}

func redirectOK(c *gin.Context, url string) {
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta http-equiv="refresh" content="0;url=`+url+`"><title>跳转中</title></head><body style="display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;font-family:sans-serif;background:#f5f7fa;color:#333;font-size:15px;">跳转中...</body></html>`))
}

func (s *Server) handleAdminLogout(c *gin.Context) {
	c.SetCookie("admin_session", "", -1, "/", "", false, true)
	redirectOK(c, "/admin/login")
}

func (s *Server) handleDownloadPage(c *gin.Context) {
	id := c.Param("id")
	f := s.store.Get(id)
	if f == nil {
		c.HTML(http.StatusNotFound, "error.html", gin.H{
			"Title":     "文件未找到",
			"Message":   fmt.Sprintf("文件 %s 不存在或已被删除", id),
			"BackURL":   "/",
			"BackLabel": "返回首页",
		})
		return
	}
	hasError := c.Query("error") == "1"
	needsPwd := f.PasswordHash != ""

	data := DownloadPageData{
		File:     f,
		HasError: hasError,
		NeedsPwd: needsPwd,
	}
	if !needsPwd {
		data.Token = GenerateToken(id, s.cfg.TokenSecret, f.TokenExpireSecs)
	}
	c.HTML(http.StatusOK, "download.html", data)
}

func (s *Server) handleVerifyPassword(c *gin.Context) {
	id := c.Param("id")
	f := s.store.Get(id)
	if f == nil {
		c.HTML(http.StatusNotFound, "error.html", gin.H{
			"Title":     "文件未找到",
			"Message":   "文件不存在或已被删除",
			"BackURL":   "/",
			"BackLabel": "返回首页",
		})
		return
	}
	if f.PasswordHash == "" {
		token := GenerateToken(id, s.cfg.TokenSecret, f.TokenExpireSecs)
		c.HTML(http.StatusOK, "download.html", DownloadPageData{
			File:  f,
			Token: token,
		})
		return
	}
	password := c.PostForm("password")
	if !checkPassword(password, f.PasswordHash) {
		redirectOK(c, fmt.Sprintf("/d/%s?error=1", id))
		return
	}
	token := GenerateToken(id, s.cfg.TokenSecret, f.TokenExpireSecs)
	c.HTML(http.StatusOK, "download.html", DownloadPageData{
		File:  f,
		Token: token,
	})
}

func (s *Server) handleDownloadFile(c *gin.Context) {
	id := c.Param("id")
	token := c.Param("token")

	tokenData, err := VerifyToken(token, s.cfg.TokenSecret)
	if err != nil || tokenData.FileID != id {
		c.HTML(http.StatusOK, "error.html", gin.H{
			"Title":     "下载链接已过期",
			"Message":   "该下载链接已过期，请点击下方按钮返回原页面重新获取下载链接。",
			"BackURL":   fmt.Sprintf("/d/%s", id),
			"BackLabel": "返回下载页面",
		})
		return
	}

	f := s.store.Get(id)
	if f == nil {
		c.HTML(http.StatusNotFound, "error.html", gin.H{
			"Title":     "文件未找到",
			"Message":   "文件不存在或已被删除",
			"BackURL":   "/",
			"BackLabel": "返回首页",
		})
		return
	}

	c.FileAttachment(f.StoredPath, f.Filename)
}

func (s *Server) handleAdminPage(c *gin.Context) {
	files := s.store.List()
	c.HTML(http.StatusOK, "admin.html", gin.H{
		"Files":           files,
		"AdminUser":       s.cfg.CurrentAdminUser(),
		"DefaultTTL":      s.cfg.DefaultTTL,
		"Port":            s.cfg.Port,
		"UploadDir":       s.cfg.UploadDir,
		"DataFile":        s.cfg.DataFile,
		"AuthMode":        s.cfg.AuthMode,
		"DownloadBaseURL": s.cfg.DownloadBaseURL,
	})
}

func (s *Server) handleAdminUpload(c *gin.Context) {
	file, err := c.FormFile("file")
	if err != nil {
		c.String(http.StatusBadRequest, "请选择要上传的文件")
		return
	}

	password := c.PostForm("password")
	ttlStr := c.PostForm("ttl")
	alias := c.PostForm("alias")
	ttl := s.cfg.DefaultTTL
	if ttlStr != "" {
		if v, err := strconv.Atoi(ttlStr); err == nil && v > 0 {
			ttl = v
		}
	}

	id := generateID()
	ext := filepath.Ext(file.Filename)
	storedName := id + ext
	storedPath := filepath.Join(s.cfg.UploadDir, storedName)

	if err := c.SaveUploadedFile(file, storedPath); err != nil {
		c.String(http.StatusInternalServerError, "文件保存失败")
		return
	}

	osStat, _ := os.Stat(storedPath)
	passwordHash := ""
	if password != "" {
		hash, err := hashPassword(password)
		if err != nil {
			c.String(http.StatusInternalServerError, "密码加密失败")
			return
		}
		passwordHash = hash
	}

	record := &FileRecord{
		ID:              id,
		Filename:        file.Filename,
		Alias:           alias,
		StoredPath:      storedPath,
		Size:            osStat.Size(),
		PasswordHash:    passwordHash,
		CreatedAt:       time.Now(),
		TokenExpireSecs: ttl,
	}
	s.store.Add(record)

	redirectOK(c, "/admin/")
}

func (s *Server) handleAdminDelete(c *gin.Context) {
	id := c.Param("id")
	f := s.store.Get(id)
	if f == nil {
		redirectOK(c, "/admin/")
		return
	}
	os.Remove(f.StoredPath)
	s.store.Delete(id)
	redirectOK(c, "/admin/")
}

func (s *Server) handleAdminSettings(c *gin.Context) {
	username := c.PostForm("admin_user")
	password := c.PostForm("admin_password")
	ttlStr := c.PostForm("default_ttl")
	downloadBaseURL := c.PostForm("download_base_url")

	if username != "" {
		s.cfg.SetAdminUser(username)
	}
	if password != "" {
		s.cfg.SetPassword(password)
	}
	if ttlStr != "" {
		if v, err := strconv.Atoi(ttlStr); err == nil && v > 0 {
			s.cfg.SetDefaultTTL(v)
		}
	}
	s.cfg.SetDownloadBaseURL(downloadBaseURL)

	_ = s.cfg.Save()
	redirectOK(c, "/admin/")
}

func (s *Server) handleAdminReupload(c *gin.Context) {
	id := c.Param("id")
	f := s.store.Get(id)
	if f == nil {
		redirectOK(c, "/admin/")
		return
	}
	file, err := c.FormFile("file")
	if err != nil {
		redirectOK(c, "/admin/")
		return
	}
	os.Remove(f.StoredPath)
	ext := filepath.Ext(file.Filename)
	storedName := id + ext
	storedPath := filepath.Join(s.cfg.UploadDir, storedName)
	if err := c.SaveUploadedFile(file, storedPath); err != nil {
		c.String(http.StatusInternalServerError, "文件保存失败")
		return
	}
	osStat, _ := os.Stat(storedPath)
	f.Filename = file.Filename
	f.StoredPath = storedPath
	f.Size = osStat.Size()
	s.store.Update(f)
	redirectOK(c, "/admin/")
}

func (s *Server) handleAdminUpdate(c *gin.Context) {
	id := c.Param("id")
	f := s.store.Get(id)
	if f == nil {
		redirectOK(c, "/admin/")
		return
	}

	alias := c.PostForm("alias")
	password := c.PostForm("password")
	ttlStr := c.PostForm("ttl")

	f.Alias = alias
	if password != "" {
		if hash, err := hashPassword(password); err == nil {
			f.PasswordHash = hash
		}
	}
	if ttlStr != "" {
		if v, err := strconv.Atoi(ttlStr); err == nil && v > 0 {
			f.TokenExpireSecs = v
		}
	}

	s.store.Update(f)
	redirectOK(c, "/admin/")
}
