package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"log"
	"os"
	"path/filepath"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"
)

//go:embed templates/*.html
var templatesFS embed.FS

type Server struct {
	cfg   *AppConfig
	store *FileStore
}

func generateID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func hashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hash), err
}

func checkPassword(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func formatFileSize(size int64) string {
	switch {
	case size >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(size)/(1024*1024*1024))
	case size >= 1024*1024:
		return fmt.Sprintf("%.2f MB", float64(size)/(1024*1024))
	case size >= 1024:
		return fmt.Sprintf("%.2f KB", float64(size)/1024)
	default:
		return fmt.Sprintf("%d B", size)
	}
}

func main() {
	cfg := NewAppConfig("config.json")

	os.MkdirAll(cfg.UploadDir, 0755)

	store := NewFileStore(cfg.DataFile)
	srv := &Server{cfg: cfg, store: store}

	r := gin.Default()
	tmpl := template.Must(template.New("").Funcs(template.FuncMap{
		"formatSize": formatFileSize,
	}).ParseFS(templatesFS, "templates/*.html"))
	r.SetHTMLTemplate(tmpl)

	r.GET("/d/:id", srv.handleDownloadPage)
	r.POST("/d/:id", srv.handleVerifyPassword)
	r.GET("/d/:id/dl/:token", srv.handleDownloadFile)

	r.GET("/admin", srv.handleAdminLogin)

	admin := r.Group("/admin", adminAuth(cfg))
	admin.GET("/login", srv.handleAdminLogin)
	admin.POST("/login", srv.handleAdminLogin)
	admin.GET("/logout", srv.handleAdminLogout)
	admin.GET("/", srv.handleAdminPage)
	admin.POST("/upload", srv.handleAdminUpload)
	admin.POST("/update/:id", srv.handleAdminUpdate)
	admin.POST("/reupload/:id", srv.handleAdminReupload)
	admin.POST("/delete/:id", srv.handleAdminDelete)
	admin.POST("/settings", srv.handleAdminSettings)

	r.GET("/sso/v", srv.handleSSOCallback)

	addr := fmt.Sprintf(":%d", cfg.Port)
	dir, _ := os.Getwd()
	log.Printf("EasyDown 启动成功")
	log.Printf("管理后台: http://localhost%s/admin/", addr)
	log.Printf("下载链接基础路径: http://localhost%s/d/", addr)
	log.Printf("配置文件: %s", filepath.Join(dir, "config.json"))
	log.Printf("上传目录: %s", filepath.Join(dir, cfg.UploadDir))

	r.Run(addr)
}
