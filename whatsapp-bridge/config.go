package main

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

const (
	envBridgeHost  = "WHATSAPP_BRIDGE_HOST"
	envBridgePort  = "WHATSAPP_BRIDGE_PORT"
	envBridgeToken = "WHATSAPP_BRIDGE_TOKEN"

	defaultBridgeHost = "127.0.0.1"
	defaultBridgePort = 8080

	minTokenLength        = 32
	minTokenDistinctChars = 8
)

// Config holds the validated runtime configuration of the bridge.
type Config struct {
	Host   string
	Port   int
	Token  string
	Policy SyncPolicy
	Send   SendPolicy
	Dirs   RuntimeDirs
	Limits Limits
	Log    LogConfig
	// RLIMIT_NOFILE ceiling (WHATSAPP_MAX_OPEN_FILES)
	MaxOpenFiles uint64
}

// Addr returns the listen address in host:port form (IPv6-safe).
func (c Config) Addr() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

// IsLoopback reports whether the configured bind host is a loopback address.
func (c Config) IsLoopback() bool {
	return isLoopbackHost(c.Host)
}

// String never includes the token, so a Config can be logged safely.
func (c Config) String() string {
	return fmt.Sprintf("Config{Host:%s Port:%d Token:[REDACTED] SyncMode:%s StaticAllowlist:%d entries MonitorWrite:%t SendMode:%s SendAllowlist:%d entries}",
		c.Host, c.Port, c.Policy.Mode, c.Policy.StaticCount(), c.Policy.AllowMonitorWrite, c.Send.EffectiveMode(), c.Send.AllowlistCount())
}

// RFC 6750 b64token. Hex and base64 tokens (e.g. openssl rand) both match.
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9\-._~+/]+=*$`)

var hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$`)

// Substrings that mark documentation placeholders. Compared case-insensitively.
var insecureTokenMarkers = []string{
	"changeme", "change_me", "change-me",
	"replaceme", "replace_me", "replace-me",
	"example", "placeholder",
	"your_token", "your-token", "yourtoken",
}

// loadConfig reads and validates the bridge configuration. getenv is
// injected so the validation can be tested without touching the process
// environment. Error messages name variables but never echo their values.
func loadConfig(getenv func(string) string) (Config, error) {
	cfg := Config{Host: defaultBridgeHost, Port: defaultBridgePort}

	if raw, set := lookup(getenv, envBridgeHost); set {
		if err := validateHost(raw); err != nil {
			return Config{}, err
		}
		cfg.Host = raw
	}

	if raw, set := lookup(getenv, envBridgePort); set {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			return Config{}, fmt.Errorf("%s must be an integer between 1 and 65535", envBridgePort)
		}
		cfg.Port = port
	}

	token, err := loadBridgeToken(getenv)
	if err != nil {
		return Config{}, err
	}
	cfg.Token = token

	policy, err := loadSyncPolicy(getenv)
	if err != nil {
		return Config{}, err
	}
	cfg.Policy = policy

	if cfg.Send, err = loadSendPolicy(getenv); err != nil {
		return Config{}, err
	}
	if cfg.Send.Mode == SendModeAll && !cfg.IsLoopback() {
		return Config{}, fmt.Errorf("%s=all is only allowed with a loopback %s", envSendMode, envBridgeHost)
	}

	if cfg.Dirs, err = loadRuntimeDirs(getenv); err != nil {
		return Config{}, err
	}
	if cfg.Limits, err = loadLimits(getenv); err != nil {
		return Config{}, err
	}
	if cfg.Log, err = loadLogConfig(getenv); err != nil {
		return Config{}, err
	}
	if cfg.MaxOpenFiles, err = loadMaxOpenFiles(getenv); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// lookup returns the raw value and whether the variable is set to a non-empty value.
func lookup(getenv func(string) string, key string) (string, bool) {
	v := getenv(key)
	return v, v != ""
}

func validateHost(host string) error {
	if strings.TrimSpace(host) != host {
		return fmt.Errorf("%s must not contain surrounding whitespace", envBridgeHost)
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	if hostnamePattern.MatchString(host) && len(host) <= 253 {
		return nil
	}
	return fmt.Errorf("%s must be an IP address or hostname without scheme, port or path", envBridgeHost)
}

// validateToken checks a token from the variable or file named by source.
func validateToken(token, source string) error {
	if token == "" {
		return fmt.Errorf("%s is required (generate one with: openssl rand -hex 32)", source)
	}
	if len(token) < minTokenLength {
		return fmt.Errorf("%s must be at least %d characters long", source, minTokenLength)
	}
	if !tokenPattern.MatchString(token) {
		return fmt.Errorf("%s contains invalid characters (allowed: A-Z a-z 0-9 - . _ ~ + / and trailing =)", source)
	}
	lower := strings.ToLower(token)
	for _, marker := range insecureTokenMarkers {
		if strings.Contains(lower, marker) {
			return fmt.Errorf("%s looks like a placeholder value; generate a random token", source)
		}
	}
	if distinctChars(token) < minTokenDistinctChars {
		return fmt.Errorf("%s has too little variety; generate a random token", source)
	}
	return nil
}

func distinctChars(s string) int {
	seen := make(map[rune]struct{})
	for _, r := range s {
		seen[r] = struct{}{}
	}
	return len(seen)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
