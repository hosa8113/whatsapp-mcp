package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"go.mau.fi/whatsmeow/types"
)

const (
	envSendMode      = "WHATSAPP_SEND_MODE"
	envSendAllowlist = "WHATSAPP_SEND_ALLOWLIST"
)

// SendMode controls which recipients the bridge sends application messages
// to (POST /api/send). It is independent of the chat sync policy: storing or
// reading a chat never permits sending to it, and vice versa. WhatsApp
// protocol traffic (receipts, key exchange, keepalives) is not affected.
type SendMode string

const (
	SendModeNone      SendMode = "none"
	SendModeAllowlist SendMode = "allowlist"
	SendModeAll       SendMode = "all"
)

// Safe, fixed reasons for a refused send. They never contain recipients.
const (
	sendDeniedDisabled   = "send_disabled"
	sendDeniedNotAllowed = "recipient_not_allowed"
	sendInvalidRecipient = "invalid_recipient"
)

// SendPolicy is the single decision point for application message sending.
// The zero value denies everything.
type SendPolicy struct {
	Mode      SendMode
	allowlist map[string]struct{}
}

// Decide returns "" if a message may be sent to the canonical recipient,
// otherwise the reason for the refusal.
//
//	none:      never
//	all:       always
//	allowlist: recipient must be listed exactly (phone number, LID and group
//	           JIDs are distinct recipients; an empty list allows nobody)
func (p SendPolicy) Decide(recipient types.JID) string {
	switch p.Mode {
	case SendModeAll:
		return ""
	case SendModeAllowlist:
		if _, ok := p.allowlist[recipient.String()]; ok {
			return ""
		}
		return sendDeniedNotAllowed
	default:
		return sendDeniedDisabled
	}
}

// EffectiveMode is the mode Decide applies; the zero value reports "none".
func (p SendPolicy) EffectiveMode() SendMode {
	switch p.Mode {
	case SendModeAllowlist, SendModeAll:
		return p.Mode
	default:
		return SendModeNone
	}
}

// AllowlistCount returns the number of distinct canonical allowlist entries.
func (p SendPolicy) AllowlistCount() int {
	return len(p.allowlist)
}

const sendAllowlistFingerprintDomain = "whatsapp-mcp/send-allowlist/v1\n"

// AllowlistFingerprint returns "sha256:<hex>" over the domain string followed
// by the byte-wise sorted canonical recipient JIDs joined with "\n". Like the
// chat allowlist fingerprint it is not an anonymisation and must not be logged.
func (p SendPolicy) AllowlistFingerprint() string {
	jids := make([]string, 0, len(p.allowlist))
	for jid := range p.allowlist {
		jids = append(jids, jid)
	}
	sort.Strings(jids)
	sum := sha256.Sum256([]byte(sendAllowlistFingerprintDomain + strings.Join(jids, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// loadSendPolicy reads and validates the send policy. Error messages name the
// variable and the entry position, never the value.
func loadSendPolicy(getenv func(string) string) (SendPolicy, error) {
	mode, err := parseSendMode(getenv(envSendMode))
	if err != nil {
		return SendPolicy{}, err
	}
	allowlist, err := parseSendAllowlist(getenv(envSendAllowlist))
	if err != nil {
		return SendPolicy{}, err
	}
	if len(allowlist) > 0 && mode != SendModeAllowlist {
		return SendPolicy{}, fmt.Errorf("%s must be empty unless %s=allowlist (it would have no effect in mode %s)", envSendAllowlist, envSendMode, mode)
	}
	return SendPolicy{Mode: mode, allowlist: allowlist}, nil
}

func parseSendMode(raw string) (SendMode, error) {
	switch raw {
	case "":
		return SendModeNone, nil
	case string(SendModeNone), string(SendModeAllowlist), string(SendModeAll):
		return SendMode(raw), nil
	default:
		return "", fmt.Errorf("%s must be one of: none, allowlist, all", envSendMode)
	}
}

// parseSendAllowlist splits a comma-separated list. Spaces and tabs around
// the commas are allowed; every entry must then be a valid recipient. Empty
// entries are errors, duplicates (also phone number vs. its JID) are merged.
func parseSendAllowlist(raw string) (map[string]struct{}, error) {
	allowlist := make(map[string]struct{})
	if strings.TrimSpace(raw) == "" {
		return allowlist, nil
	}
	for i, item := range strings.Split(raw, ",") {
		jid, err := normalizeRecipient(strings.Trim(item, " \t"))
		if err != nil {
			return nil, fmt.Errorf("%s entry #%d is not a valid recipient: %v", envSendAllowlist, i+1, err)
		}
		allowlist[jid.String()] = struct{}{}
	}
	return allowlist, nil
}

var (
	// E.164: at most 15 digits, country codes never start with 0.
	phoneNumberPattern = regexp.MustCompile(`^[1-9][0-9]{6,14}$`)
	lidUserPattern     = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	recipientCharset   = regexp.MustCompile(`^[0-9A-Za-z+@.:-]+$`)
)

var errRecipientEmpty = errors.New("empty recipient")

// normalizeRecipient is the only parser for send recipients, used for both
// WHATSAPP_SEND_ALLOWLIST and incoming requests. Accepted forms:
//
//	41790000000 / +41790000000      international number -> <digits>@s.whatsapp.net
//	<digits>@s.whatsapp.net         canonical phone number JID
//	<digits>@lid                    canonical LID JID
//	<digits>[-<digits>]@g.us        canonical group JID
//
// A leading "+" is the international prefix and is removed; nothing else is
// rewritten. Numbers starting with 0 (local or "00" prefix) are rejected,
// no country code is ever added. Device JIDs (":n"), agents, whitespace,
// control characters, wildcards, broadcast, status, newsletters and all other
// servers are rejected. Errors never contain the input.
func normalizeRecipient(raw string) (types.JID, error) {
	if raw == "" {
		return types.JID{}, errRecipientEmpty
	}
	if !recipientCharset.MatchString(raw) {
		return types.JID{}, errors.New("contains characters that are not allowed (whitespace, control or wildcard characters)")
	}
	if !strings.Contains(raw, "@") {
		number := strings.TrimPrefix(raw, "+")
		if !phoneNumberPattern.MatchString(number) {
			return types.JID{}, errors.New("not an international phone number (digits with country code, optional leading +)")
		}
		return types.NewJID(number, types.DefaultUserServer), nil
	}
	jid, err := types.ParseJID(raw)
	if err != nil {
		return types.JID{}, errors.New("unparseable JID")
	}
	if jid.Device != 0 || jid.RawAgent != 0 || jid.Integrator != 0 || strings.Contains(raw, ":") {
		return types.JID{}, errors.New("device JIDs are not allowed (use the JID without :device)")
	}
	switch jid.Server {
	case types.DefaultUserServer:
		if !phoneNumberPattern.MatchString(jid.User) {
			return types.JID{}, errors.New("user part must be an international phone number without +")
		}
	case types.HiddenUserServer:
		if !lidUserPattern.MatchString(jid.User) {
			return types.JID{}, errors.New("user part of a LID must be numeric")
		}
	case types.GroupServer:
		if !groupUserPattern.MatchString(jid.User) {
			return types.JID{}, errors.New("invalid group id")
		}
	default:
		return types.JID{}, errors.New("unsupported recipient type (use a phone number, @s.whatsapp.net, @lid or @g.us)")
	}
	if jid.String() != raw {
		return types.JID{}, errors.New("not a canonical JID")
	}
	return jid, nil
}

// logSendPolicy prints the active send policy without any recipients.
func logSendPolicy(p SendPolicy) {
	switch p.Mode {
	case SendModeAll:
		appLog.Warn("send_policy_all", "detail", "messages can be sent to any recipient by every holder of the bridge token")
	case SendModeAllowlist:
		appLog.Info("send_policy", "mode", string(p.Mode), "allowlist_entries", p.AllowlistCount())
		if p.AllowlistCount() == 0 {
			appLog.Warn("send_allowlist_empty")
		}
	default:
		appLog.Info("send_policy", "mode", string(SendModeNone))
	}
}
