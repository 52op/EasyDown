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
				c.Redirect(http.StatusFound, "/admin/login")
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
		c.HTML(http.StatusOK, "admin_login.html", nil)
		return
	}
	username := c.PostForm("username")
	password := c.PostForm("password")
	if username == s.cfg.CurrentAdminUser() && s.cfg.VerifyPassword(password) {
		token := generateSessionToken(username, s.cfg.TokenSecret)
		c.SetCookie("admin_session", token, 86400, "/", "", false, true)
		c.Redirect(http.StatusFound, "/admin/")
		return
	}
	c.HTML(http.StatusOK, "admin_login.html", gin.H{"Error": "用户名或密码错误"})
}

func (s *Server) handleAdminLogout(c *gin.Context) {
	c.SetCookie("admin_session", "", -1, "/", "", false, true)
	c.Redirect(http.StatusFound, "/admin/login")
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
		c.Redirect(http.StatusFound, fmt.Sprintf("/d/%s?error=1", id))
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
		"Files":      files,
		"AdminUser":  s.cfg.CurrentAdminUser(),
		"DefaultTTL": s.cfg.DefaultTTL,
		"Port":       s.cfg.Port,
		"UploadDir":  s.cfg.UploadDir,
		"DataFile":   s.cfg.DataFile,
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
		StoredPath:      storedPath,
		Size:            osStat.Size(),
		PasswordHash:    passwordHash,
		CreatedAt:       time.Now(),
		TokenExpireSecs: ttl,
	}
	s.store.Add(record)

	c.Redirect(http.StatusFound, "/admin/")
}

func (s *Server) handleAdminDelete(c *gin.Context) {
	id := c.Param("id")
	f := s.store.Get(id)
	if f == nil {
		c.Redirect(http.StatusFound, "/admin/")
		return
	}
	os.Remove(f.StoredPath)
	s.store.Delete(id)
	c.Redirect(http.StatusFound, "/admin/")
}

func (s *Server) handleAdminSettings(c *gin.Context) {
	username := c.PostForm("admin_user")
	password := c.PostForm("admin_password")
	ttlStr := c.PostForm("default_ttl")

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

	_ = s.cfg.Save()
	c.Redirect(http.StatusFound, "/admin/")
}
