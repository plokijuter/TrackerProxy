package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Config is the top-level configuration
type Config struct {
	Listen       string                `json:"listen"`
	CACert       string                `json:"ca_cert"`
	CAKey        string                `json:"ca_key"`
	CertCacheDir string                `json:"cert_cache_dir"`
	LogDir       string                `json:"log_dir"`
	MaxConns     int                   `json:"max_connections"`
	TLSProfiles  map[string]TLSProfile `json:"tls_profiles"`
	Rules        []Rule                `json:"rules"`
	DefaultAction string              `json:"default_action"`
	UDP          UDPConfig             `json:"udp"`
	API          APIConfig             `json:"api"`
}

// TLSProfile defines a TLS fingerprint profile
type TLSProfile struct {
	Fingerprint string `json:"fingerprint"`
}

// Rule defines a traffic matching and action rule
type Rule struct {
	Name          string            `json:"name"`
	Match         RuleMatch         `json:"match"`
	Action        string            `json:"action"` // "mitm", "tunnel", "drop"
	TLSProfile    string            `json:"tls_profile"`
	InjectHeaders map[string]string `json:"inject_headers"`
	RemoveHeaders []string          `json:"remove_headers"`
	Log           bool              `json:"log"`
}

// RuleMatch defines match criteria for a rule
type RuleMatch struct {
	Domain   string `json:"domain"`    // glob pattern (*.example.com)
	URLRegex string `json:"url_regex"` // regex pattern
	Port     []int  `json:"port"`      // port list
	Method   string `json:"method"`    // HTTP method filter
}

// UDPConfig for UDP relay and tracker translation
type UDPConfig struct {
	Enabled          bool  `json:"enabled"`
	TrackerTranslate bool  `json:"tracker_translate"`
	TrackerPorts     []int `json:"tracker_ports"`
}

// APIConfig for the REST API server
type APIConfig struct {
	Listen                string `json:"listen"`
	MaxHistory            int    `json:"max_history"`
	InterceptTimeoutSecs  int    `json:"intercept_timeout_seconds"`
}

func (c *Config) InterceptTimeout() time.Duration {
	if c.API.InterceptTimeoutSecs <= 0 {
		return 300 * time.Second
	}
	return time.Duration(c.API.InterceptTimeoutSecs) * time.Second
}

func (c *Config) IsTrackerPort(port int) bool {
	for _, p := range c.UDP.TrackerPorts {
		if p == port {
			return true
		}
	}
	return false
}

// LoadConfig reads and parses the JSON config file
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg := &Config{
		Listen:        "127.0.0.1:8080",
		MaxConns:      600,
		DefaultAction: "tunnel",
		UDP: UDPConfig{
			Enabled:          true,
			TrackerTranslate: true,
			TrackerPorts:     []int{80, 443, 451, 1337, 2710, 2810, 6881, 6969, 8000, 8080, 8443, 51413},
		},
		API: APIConfig{
			Listen:               "127.0.0.1:8082",
			MaxHistory:           2000,
			InterceptTimeoutSecs: 300,
		},
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.TLSProfiles == nil {
		cfg.TLSProfiles = map[string]TLSProfile{
			"chrome": {Fingerprint: "chrome_auto"},
		}
	}
	return cfg, nil
}

// ConfigHolder provides thread-safe config access with hot-reload
type ConfigHolder struct {
	path    string
	current atomic.Value // *Config
	mu      sync.Mutex
	modTime time.Time
}

func NewConfigHolder(path string, cfg *Config) *ConfigHolder {
	h := &ConfigHolder{path: path}
	h.current.Store(cfg)
	if info, err := os.Stat(path); err == nil {
		h.modTime = info.ModTime()
	}
	return h
}

func (h *ConfigHolder) Get() *Config {
	return h.current.Load().(*Config)
}

func (h *ConfigHolder) Reload() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	cfg, err := LoadConfig(h.path)
	if err != nil {
		return err
	}
	h.current.Store(cfg)
	if info, err := os.Stat(h.path); err == nil {
		h.modTime = info.ModTime()
	}
	return nil
}

// CheckReload reloads if the file was modified. Returns true if reloaded.
func (h *ConfigHolder) CheckReload() bool {
	info, err := os.Stat(h.path)
	if err != nil {
		return false
	}
	if info.ModTime().After(h.modTime) {
		if err := h.Reload(); err == nil {
			return true
		}
	}
	return false
}
