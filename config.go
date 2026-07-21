package main

import (
	"encoding/json"
	"os"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

type AppConfig struct {
	mu                sync.RWMutex
	path              string
	AdminUser         string `json:"admin_user"`
	AdminPasswordHash string `json:"admin_password_hash"`
	Port              int    `json:"port"`
	UploadDir         string `json:"upload_dir"`
	DataFile          string `json:"data_file"`
	TokenSecret       string `json:"token_secret"`
	DefaultTTL        int    `json:"default_ttl"`
}

func defaultAdminPasswordHash() string {
	h, _ := bcrypt.GenerateFromPassword([]byte("it0731.cn"), bcrypt.DefaultCost)
	return string(h)
}

func NewAppConfig(path string) *AppConfig {
	c := &AppConfig{path: path}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		c.AdminUser = "letvar"
		c.AdminPasswordHash = defaultAdminPasswordHash()
		c.Port = 8080
		c.UploadDir = "uploads"
		c.DataFile = "data.json"
		c.TokenSecret = generateID()
		c.DefaultTTL = 300
		c.Save()
	} else {
		c.Load()
	}
	return c
}

func (c *AppConfig) Load() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	data, err := os.ReadFile(c.path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, c)
}

func (c *AppConfig) saveLocked() error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(c.path, data, 0644)
}

func (c *AppConfig) Save() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.saveLocked()
}

func (c *AppConfig) CurrentAdminUser() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.AdminUser
}

func (c *AppConfig) VerifyPassword(password string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return bcrypt.CompareHashAndPassword([]byte(c.AdminPasswordHash), []byte(password)) == nil
}

func (c *AppConfig) SetAdminUser(user string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.AdminUser = user
	_ = c.saveLocked()
}

func (c *AppConfig) SetPassword(password string) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.AdminPasswordHash = string(h)
	_ = c.saveLocked()
}

func (c *AppConfig) SetDefaultTTL(ttl int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.DefaultTTL = ttl
	_ = c.saveLocked()
}
