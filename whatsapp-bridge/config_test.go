package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// newTestToken returns a fresh random token that exists only for this test run.
func newTestToken(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("generate test token: %v", err)
	}
	return hex.EncodeToString(buf)
}

func envMap(m map[string]string) func(string) string {
	return func(key string) string { return m[key] }
}

func TestLoadConfigDefaults(t *testing.T) {
	token := newTestToken(t)
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: token}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Host != "127.0.0.1" || cfg.Port != 8080 {
		t.Fatalf("got %s:%d, want 127.0.0.1:8080", cfg.Host, cfg.Port)
	}
	if cfg.Addr() != "127.0.0.1:8080" {
		t.Fatalf("Addr() = %q", cfg.Addr())
	}
	if !cfg.IsLoopback() {
		t.Fatal("default bind address must be loopback")
	}
}

func TestLoadConfigCustomPort(t *testing.T) {
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t), envBridgePort: "18080"}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Port != 18080 || cfg.Addr() != "127.0.0.1:18080" {
		t.Fatalf("got port %d addr %s", cfg.Port, cfg.Addr())
	}
}

func TestLoadConfigInvalidPort(t *testing.T) {
	for _, port := range []string{"0", "65536", "-1", "abc", "80a", " 8080", "8080 ", "1e3", "99999999999999999999"} {
		t.Run(port, func(t *testing.T) {
			_, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t), envBridgePort: port}))
			if err == nil {
				t.Fatalf("port %q accepted", port)
			}
			if !strings.Contains(err.Error(), envBridgePort) {
				t.Fatalf("error does not name the variable: %v", err)
			}
		})
	}
}

func TestLoadConfigHost(t *testing.T) {
	valid := map[string]bool{"127.0.0.1": true, "::1": true, "localhost": true, "0.0.0.0": false, "bridge": false}
	for host, loopback := range valid {
		t.Run("valid/"+host, func(t *testing.T) {
			cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t), envBridgeHost: host}))
			if err != nil {
				t.Fatalf("host %q rejected: %v", host, err)
			}
			if cfg.IsLoopback() != loopback {
				t.Fatalf("IsLoopback(%q) = %v, want %v", host, cfg.IsLoopback(), loopback)
			}
		})
	}
	if got := (Config{Host: "::1", Port: 8080}).Addr(); got != "[::1]:8080" {
		t.Fatalf("IPv6 Addr() = %q", got)
	}
	for _, host := range []string{"http://127.0.0.1", "127.0.0.1:8080", "a/b", " 127.0.0.1", "host name", "-bad"} {
		t.Run("invalid/"+host, func(t *testing.T) {
			if _, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t), envBridgeHost: host})); err == nil {
				t.Fatalf("host %q accepted", host)
			}
		})
	}
}

func TestLoadConfigMissingToken(t *testing.T) {
	_, err := loadConfig(envMap(map[string]string{}))
	if err == nil || !strings.Contains(err.Error(), envBridgeToken) {
		t.Fatalf("missing token not rejected: %v", err)
	}
}

func TestLoadConfigEmptyToken(t *testing.T) {
	for _, token := range []string{"", " ", strings.Repeat(" ", 40)} {
		if _, err := loadConfig(envMap(map[string]string{envBridgeToken: token})); err == nil {
			t.Fatalf("empty/blank token %q accepted", token)
		}
	}
}

func TestLoadConfigTooShortToken(t *testing.T) {
	token := newTestToken(t)[:minTokenLength-1]
	_, err := loadConfig(envMap(map[string]string{envBridgeToken: token}))
	if err == nil {
		t.Fatal("31-character token accepted")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatal("error message contains the token")
	}
	if _, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t)[:minTokenLength]})); err != nil {
		t.Fatalf("32-character random token rejected: %v", err)
	}
}

func TestLoadConfigRejectsInsecureTokens(t *testing.T) {
	tokens := []string{
		strings.Repeat("a", 64),
		strings.Repeat("ab", 32),
		"changeme_changeme_changeme_changeme",
		"CHANGE_ME_generate_with_openssl_rand_hex_32",
		"replace-me-with-a-real-random-token-value",
		"this-is-an-example-token-0123456789abcdef",
		"placeholder0123456789abcdefghijklmnopqrstuvwxyz",
		"your_token_here_0123456789abcdefghijklmnop",
	}
	if example := envExampleToken(t); example != "" {
		tokens = append(tokens, example)
	}
	for _, token := range tokens {
		_, err := loadConfig(envMap(map[string]string{envBridgeToken: token}))
		if err == nil {
			t.Errorf("insecure token %q accepted", token)
			continue
		}
		if strings.Contains(err.Error(), token) {
			t.Errorf("error message contains the token")
		}
	}
}

func TestLoadConfigRejectsInvalidTokenCharacters(t *testing.T) {
	base := newTestToken(t)
	for _, token := range []string{base + " x", base + "\n", "\t" + base, base + "\"", base + ",other", base + "ä"} {
		if _, err := loadConfig(envMap(map[string]string{envBridgeToken: token})); err == nil {
			t.Errorf("token with invalid characters accepted: %q", token)
		}
	}
}

func TestConfigStringRedactsToken(t *testing.T) {
	token := newTestToken(t)
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: token}))
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.String(); strings.Contains(s, token) || !strings.Contains(s, "[REDACTED]") {
		t.Fatalf("String() leaks or does not redact token: %s", s)
	}
}

// envExampleToken returns the token placeholder from the repository's
// .env.example so the documented value is guaranteed to be rejected.
func envExampleToken(t *testing.T) string {
	t.Helper()
	f, err := os.Open("../.env.example")
	if err != nil {
		t.Fatalf("open ../.env.example: %v", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if value, ok := strings.CutPrefix(strings.TrimSpace(scanner.Text()), envBridgeToken+"="); ok {
			return value
		}
	}
	t.Fatalf("%s not found in .env.example", envBridgeToken)
	return ""
}
