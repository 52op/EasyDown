package main

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

type FileRecord struct {
	ID              string    `json:"id"`
	Filename        string    `json:"filename"`
	Alias           string    `json:"alias"`
	StoredPath      string    `json:"stored_path"`
	Size            int64     `json:"size"`
	PasswordHash    string    `json:"password_hash"`
	CreatedAt       time.Time `json:"created_at"`
	TokenExpireSecs int       `json:"token_expire_secs"`
}

type FileStore struct {
	mu    sync.RWMutex
	Files map[string]*FileRecord `json:"files"`
	path  string
}

func NewFileStore(path string) *FileStore {
	s := &FileStore{
		Files: make(map[string]*FileRecord),
		path:  path,
	}
	s.Load()
	return s
}

func (s *FileStore) saveLocked() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, data, 0644)
}

func (s *FileStore) Save() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.saveLocked()
}

func (s *FileStore) Load() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return json.Unmarshal(data, s)
}

func (s *FileStore) Add(record *FileRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Files[record.ID] = record
	_ = s.saveLocked()
}

func (s *FileStore) Get(id string) *FileRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Files[id]
}

func (s *FileStore) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.Files, id)
	_ = s.saveLocked()
}

func (s *FileStore) Update(record *FileRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Files[record.ID] = record
	_ = s.saveLocked()
}

func (s *FileStore) List() []*FileRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]*FileRecord, 0, len(s.Files))
	for _, f := range s.Files {
		result = append(result, f)
	}
	return result
}
