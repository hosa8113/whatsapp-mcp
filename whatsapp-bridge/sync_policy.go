package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"
)

const (
	envChatSyncMode      = "WHATSAPP_CHAT_SYNC_MODE"
	envChatAllowlist     = "WHATSAPP_CHAT_ALLOWLIST"
	envAllowMonitorWrite = "WHATSAPP_BRIDGE_ALLOW_MONITOR_WRITE"
)

// SyncMode controls which chats the bridge stores in messages.db and which
// stored chats may be read back. It does not influence what WhatsApp
// delivers to the linked device on the protocol level.
type SyncMode string

const (
	SyncModeNone      SyncMode = "none"
	SyncModeAllowlist SyncMode = "allowlist"
	SyncModeAll       SyncMode = "all"
)

var (
	digitsPattern    = regexp.MustCompile(`^[0-9]+$`)
	groupUserPattern = regexp.MustCompile(`^[0-9]+(-[0-9]+)?$`)
)

// SyncPolicy is the single decision point for storing and reading chats.
type SyncPolicy struct {
	Mode SyncMode
	// AllowMonitorWrite enables POST/DELETE on /api/monitor. Dynamic entries
	// can only narrow the static allowlist, never extend it.
	AllowMonitorWrite bool
	static            map[string]struct{}
}

// DynamicLookup reports whether a chat JID is present in the dynamic
// monitoring table. Errors make the policy deny the chat.
type DynamicLookup func(chatJID string) (bool, error)

// Allows reports whether messages of chatJID may be stored and read.
//
//	none:      never
//	all:       always
//	allowlist: chatJID must be a valid chat JID in the static allowlist and,
//	           if monitor writes are enabled, also present in the dynamic table.
func (p SyncPolicy) Allows(chatJID string, dynamic DynamicLookup) bool {
	switch p.Mode {
	case SyncModeAll:
		return true
	case SyncModeAllowlist:
		if !p.InStaticAllowlist(chatJID) {
			return false
		}
		if !p.AllowMonitorWrite {
			return true
		}
		if dynamic == nil {
			return false
		}
		present, err := dynamic(chatJID)
		return err == nil && present
	default:
		return false
	}
}

// InStaticAllowlist reports whether chatJID is listed in WHATSAPP_CHAT_ALLOWLIST.
func (p SyncPolicy) InStaticAllowlist(chatJID string) bool {
	_, ok := p.static[chatJID]
	return ok
}

// StaticCount returns the number of distinct static allowlist entries.
func (p SyncPolicy) StaticCount() int {
	return len(p.static)
}

// policySemanticsVersion must be increased whenever the meaning of the policy
// fields or the fingerprint changes. The MCP server refuses data access on a
// version it does not know.
const policySemanticsVersion = 1

const allowlistFingerprintDomain = "whatsapp-mcp/chat-allowlist/v1\n"

// AllowlistFingerprint returns "sha256:<hex>" over the domain string followed
// by the byte-wise sorted static JIDs joined with "\n". It lets the MCP server
// detect a differing allowlist. It is NOT an anonymisation of the JIDs (the
// input space is small) and must not be logged.
func (p SyncPolicy) AllowlistFingerprint() string {
	jids := make([]string, 0, len(p.static))
	for jid := range p.static {
		jids = append(jids, jid)
	}
	sort.Strings(jids)
	sum := sha256.Sum256([]byte(allowlistFingerprintDomain + strings.Join(jids, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// loadSyncPolicy reads and validates the storage policy. Error messages
// never contain JIDs.
func loadSyncPolicy(getenv func(string) string) (SyncPolicy, error) {
	mode, err := parseSyncMode(getenv(envChatSyncMode))
	if err != nil {
		return SyncPolicy{}, err
	}
	static, err := parseChatAllowlist(getenv(envChatAllowlist))
	if err != nil {
		return SyncPolicy{}, err
	}
	if mode == SyncModeAll && len(static) > 0 {
		return SyncPolicy{}, fmt.Errorf("%s must be empty when %s=all (all chats would be stored regardless of the list)", envChatAllowlist, envChatSyncMode)
	}
	write, err := parseStrictBool(envAllowMonitorWrite, getenv(envAllowMonitorWrite))
	if err != nil {
		return SyncPolicy{}, err
	}
	return SyncPolicy{Mode: mode, AllowMonitorWrite: write, static: static}, nil
}

func parseSyncMode(raw string) (SyncMode, error) {
	switch raw {
	case "":
		return SyncModeNone, nil
	case string(SyncModeNone), string(SyncModeAllowlist), string(SyncModeAll):
		return SyncMode(raw), nil
	default:
		return "", fmt.Errorf("%s must be one of: none, allowlist, all", envChatSyncMode)
	}
}

func parseChatAllowlist(raw string) (map[string]struct{}, error) {
	static := make(map[string]struct{})
	if strings.TrimSpace(raw) == "" {
		return static, nil
	}
	for i, item := range strings.Split(raw, ",") {
		jid, err := parseChatJID(strings.TrimSpace(item))
		if err != nil {
			return nil, fmt.Errorf("%s entry #%d is not a valid chat JID: %v", envChatAllowlist, i+1, err)
		}
		static[jid] = struct{}{}
	}
	return static, nil
}

// parseChatJID accepts only canonical, full chat JIDs of direct chats
// (@s.whatsapp.net), LID chats (@lid), groups (@g.us) and channels
// (@newsletter). Phone-number and LID forms of the same person are distinct
// identities and are never mapped onto each other.
func parseChatJID(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("empty entry")
	}
	jid, err := types.ParseJID(raw)
	if err != nil {
		return "", fmt.Errorf("unparseable JID")
	}
	switch jid.Server {
	case types.DefaultUserServer, types.HiddenUserServer, types.NewsletterServer:
		if !digitsPattern.MatchString(jid.User) {
			return "", fmt.Errorf("user part must be numeric")
		}
	case types.GroupServer:
		if !groupUserPattern.MatchString(jid.User) {
			return "", fmt.Errorf("invalid group id")
		}
	default:
		return "", fmt.Errorf("unsupported server (use @s.whatsapp.net, @lid, @g.us or @newsletter)")
	}
	if jid.Device != 0 || jid.RawAgent != 0 || jid.Integrator != 0 || jid.String() != raw {
		return "", fmt.Errorf("not a canonical chat JID")
	}
	return raw, nil
}

// logSyncPolicy prints the active storage policy without any JIDs.
func logSyncPolicy(logger waLog.Logger, p SyncPolicy) {
	switch p.Mode {
	case SyncModeAll:
		logger.Warnf("PRIVACY NOTICE: %s=all - every message WhatsApp delivers to this device, including history sync, is stored in messages.db and readable through the MCP read tools", envChatSyncMode)
	case SyncModeAllowlist:
		logger.Infof("Chat sync mode: allowlist (%d static entries, dynamic monitoring writes enabled: %t)", p.StaticCount(), p.AllowMonitorWrite)
		if p.StaticCount() == 0 {
			logger.Warnf("%s is empty - no messages will be stored", envChatAllowlist)
		}
	default:
		logger.Infof("Chat sync mode: none - no messages are stored (WhatsApp still delivers them to the session)")
	}
}

func parseStrictBool(name, raw string) (bool, error) {
	switch raw {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be true or false", name)
	}
}
