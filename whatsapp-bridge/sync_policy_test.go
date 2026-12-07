package main

import (
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"testing"
)

type policyVectors struct {
	PolicyVersion int `json:"policy_version"`
	Fingerprints  []struct {
		Name        string            `json:"name"`
		Env         map[string]string `json:"env"`
		Fingerprint string            `json:"fingerprint"`
	} `json:"fingerprints"`
	ValidJIDs   []string `json:"valid_jids"`
	InvalidJIDs []string `json:"invalid_jids"`
	Configs     []struct {
		Name   string            `json:"name"`
		Env    map[string]string `json:"env"`
		Error  bool              `json:"error"`
		Mode   string            `json:"mode"`
		Static []string          `json:"static"`
		Write  bool              `json:"write"`
	} `json:"configs"`
	Decisions []struct {
		Name         string            `json:"name"`
		Env          map[string]string `json:"env"`
		Dynamic      []string          `json:"dynamic"`
		DynamicError bool              `json:"dynamic_error"`
		JID          string            `json:"jid"`
		Allowed      bool              `json:"allowed"`
	} `json:"decisions"`
}

// loadPolicyVectors reads the vectors shared with the Python test suite.
func loadPolicyVectors(t *testing.T) policyVectors {
	t.Helper()
	data, err := os.ReadFile("../testdata/sync_policy_vectors.json")
	if err != nil {
		t.Fatalf("read shared vectors: %v", err)
	}
	var v policyVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse shared vectors: %v", err)
	}
	if len(v.ValidJIDs) == 0 || len(v.InvalidJIDs) == 0 || len(v.Configs) == 0 || len(v.Decisions) == 0 {
		t.Fatal("shared vectors are incomplete")
	}
	return v
}

func staticList(p SyncPolicy) []string {
	out := make([]string, 0, len(p.static))
	for jid := range p.static {
		out = append(out, jid)
	}
	sort.Strings(out)
	return out
}

func TestSharedVectorsJIDs(t *testing.T) {
	v := loadPolicyVectors(t)
	for _, jid := range v.ValidJIDs {
		if got, err := parseChatJID(jid); err != nil || got != jid {
			t.Errorf("valid JID %q rejected: %v", jid, err)
		}
	}
	for _, jid := range v.InvalidJIDs {
		if _, err := parseChatJID(jid); err == nil {
			t.Errorf("invalid JID %q accepted", jid)
		}
	}
}

func TestSharedVectorsConfigs(t *testing.T) {
	for _, c := range loadPolicyVectors(t).Configs {
		t.Run(c.Name, func(t *testing.T) {
			p, err := loadSyncPolicy(envMap(c.Env))
			if c.Error {
				if err == nil {
					t.Fatal("expected configuration error")
				}
				for _, value := range c.Env {
					if strings.Contains(value, "@") && strings.Contains(err.Error(), value) {
						t.Fatal("error message contains a JID")
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			want := append([]string{}, c.Static...)
			sort.Strings(want)
			if string(p.Mode) != c.Mode || p.AllowMonitorWrite != c.Write || strings.Join(staticList(p), ",") != strings.Join(want, ",") {
				t.Fatalf("got mode=%s write=%v static=%v", p.Mode, p.AllowMonitorWrite, staticList(p))
			}
		})
	}
}

func TestSharedVectorsDecisions(t *testing.T) {
	for _, d := range loadPolicyVectors(t).Decisions {
		t.Run(d.Name, func(t *testing.T) {
			p, err := loadSyncPolicy(envMap(d.Env))
			if err != nil {
				t.Fatalf("config error: %v", err)
			}
			dynamic := func(jid string) (bool, error) {
				if d.DynamicError {
					return false, errors.New("simulated database error")
				}
				for _, entry := range d.Dynamic {
					if entry == jid {
						return true, nil
					}
				}
				return false, nil
			}
			if got := p.Allows(d.JID, dynamic); got != d.Allowed {
				t.Fatalf("Allows(%q) = %v, want %v", d.JID, got, d.Allowed)
			}
		})
	}
}

func TestSharedVectorsFingerprints(t *testing.T) {
	v := loadPolicyVectors(t)
	if v.PolicyVersion != policySemanticsVersion {
		t.Fatalf("vectors describe policy version %d, bridge implements %d", v.PolicyVersion, policySemanticsVersion)
	}
	if len(v.Fingerprints) == 0 {
		t.Fatal("no fingerprint vectors")
	}
	for _, f := range v.Fingerprints {
		t.Run(f.Name, func(t *testing.T) {
			p, err := loadSyncPolicy(envMap(f.Env))
			if err != nil {
				t.Fatal(err)
			}
			if got := p.AllowlistFingerprint(); got != f.Fingerprint {
				t.Fatalf("fingerprint = %s, want %s", got, f.Fingerprint)
			}
		})
	}
}

func TestDefaultConfigIsPrivate(t *testing.T) {
	cfg, err := loadConfig(envMap(map[string]string{envBridgeToken: newTestToken(t)}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.Mode != SyncModeNone || cfg.Policy.AllowMonitorWrite || cfg.Policy.StaticCount() != 0 {
		t.Fatalf("default policy is not deny-by-default: %s", cfg)
	}
}

func TestInvalidPolicyFailsConfigLoad(t *testing.T) {
	for _, env := range []map[string]string{
		{envChatSyncMode: "everything"},
		{envChatSyncMode: "allowlist", envChatAllowlist: "not-a-jid"},
		{envAllowMonitorWrite: "yes"},
	} {
		env[envBridgeToken] = newTestToken(t)
		if _, err := loadConfig(envMap(env)); err == nil {
			t.Fatalf("invalid policy accepted by loadConfig: %v", env)
		}
	}
}

func TestAllowsWithNilDynamicLookupDenies(t *testing.T) {
	p, err := loadSyncPolicy(envMap(map[string]string{
		envChatSyncMode: "allowlist", envChatAllowlist: "10000000001@s.whatsapp.net", envAllowMonitorWrite: "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if p.Allows("10000000001@s.whatsapp.net", nil) {
		t.Fatal("missing dynamic lookup must deny")
	}
}

func TestConfigStringHasNoJIDs(t *testing.T) {
	cfg, err := loadConfig(envMap(map[string]string{
		envBridgeToken: newTestToken(t), envChatSyncMode: "allowlist", envChatAllowlist: "10000000001@s.whatsapp.net",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.String(); strings.Contains(s, "10000000001") || !strings.Contains(s, "1 entries") {
		t.Fatalf("String() = %s", s)
	}
}
