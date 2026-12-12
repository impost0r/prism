package modules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// MaxUploadSize caps how large a single uploaded module DLL can be. Without a
// cap an authenticated operator could exhaust disk with arbitrary uploads.
const MaxUploadSize = 10 * 1024 * 1024

// Categories we know how to scan. Uploads under any other label would be
// written to disk but invisible to a fresh scan on restart, so reject them.
var allowedCategories = map[string]bool{
	"elevation":   true,
	"recon":       true,
	"lateral":     true,
	"persistence": true,
	"credential":  true,
	"fileops":     true,
	"keylogger":   true,
	"pivot":       true,
}

type Module struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Size        int64  `json:"size"`
	Description string `json:"description"`
	Category    string `json:"category"`
}

type Store struct {
	dir     string
	modules map[string]*Module
	mu      sync.RWMutex
}

func NewStore(dir string) *Store {
	s := &Store{
		dir:     dir,
		modules: make(map[string]*Module),
	}
	s.mu.Lock()
	s.scan()
	s.mu.Unlock()
	return s
}

func (s *Store) scan() {
	for cat := range allowedCategories {
		catDir := filepath.Join(s.dir, cat)
		entries, err := os.ReadDir(catDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			dllPath := filepath.Join(catDir, e.Name(), e.Name()+".dll")
			info, err := os.Stat(dllPath)
			if err != nil {
				continue
			}
			mod := &Module{
				Name:     e.Name(),
				Path:     dllPath,
				Size:     info.Size(),
				Category: cat,
			}
			s.modules[e.Name()] = mod
		}
	}
}

// Get holds the read lock across the file read. Without this a concurrent Add
// that overwrites the same name (non-atomic WriteFile) could serve a
// half-written DLL to the implant.
func (s *Store) Get(name string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mod, ok := s.modules[name]
	if !ok {
		return nil, fmt.Errorf("module %q not found", name)
	}
	return os.ReadFile(mod.Path)
}

func (s *Store) List() []*Module {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Module, 0, len(s.modules))
	for _, m := range s.modules {
		// Return copies so callers can't mutate the canonical entries.
		c := *m
		out = append(out, &c)
	}
	return out
}

// safeModulePath validates name+category and returns the final DLL path,
// guaranteeing it stays inside s.dir. filepath.Join does NOT reject "..", so we
// clean and prefix-check explicitly — otherwise an upload of name="../../etc/
// cron.d/x" escapes the modules directory.
func safeModulePath(dir, category, name string) (string, error) {
	if name == "" || category == "" {
		return "", fmt.Errorf("name and category required")
	}
	if !allowedCategories[category] {
		return "", fmt.Errorf("unknown category %q", category)
	}
	// Reject any path separators or traversal in the module name.
	if strings.ContainsAny(name, `/\`) || name == "." || name == ".." || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid module name %q", name)
	}

	dir = filepath.Clean(dir)
	full := filepath.Clean(filepath.Join(dir, category, name, name+".dll"))
	// Prefix-check: the cleaned path must remain inside the modules root.
	rel, err := filepath.Rel(dir, full)
	if err != nil || strings.HasPrefix(rel, "..") || rel == ".." {
		return "", fmt.Errorf("path escapes modules directory")
	}
	return full, nil
}

func (s *Store) Add(name, category string, data []byte) error {
	if len(data) > MaxUploadSize {
		return fmt.Errorf("module exceeds %d bytes", MaxUploadSize)
	}

	path, err := safeModulePath(s.dir, category, name)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	// Write to a temp file then rename, so a concurrent Get never reads a
	// half-written DLL.
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op if rename succeeded
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0640); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}

	s.modules[name] = &Module{
		Name:     name,
		Path:     path,
		Size:     int64(len(data)),
		Category: category,
	}
	return nil
}
