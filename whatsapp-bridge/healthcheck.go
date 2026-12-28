package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const maxHealthResponseBytes = 4 << 10

// Exit codes of `whatsapp-client healthcheck`. Docker reserves exit code 2
// for health checks, so every failure is 1.
const (
	healthExitReady     = 0
	healthExitUnhealthy = 1
)

var (
	errHealthTarget       = errors.New("health target is not a local address of this host")
	errHealthUnauthorized = errors.New("unauthorized")
	errHealthStatus       = errors.New("unexpected_status")
	errHealthBody         = errors.New("invalid_response")
	errHealthInconsistent = errors.New("inconsistent_response")
	errHealthTooLarge     = errors.New("response_too_large")
)

// healthNet resolves names and lists the local addresses; injected in tests.
type healthNet struct {
	lookupIP   func(ctx context.Context, host string) ([]net.IP, error)
	localAddrs func() ([]net.IP, error)
}

var systemHealthNet = healthNet{
	lookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	},
	localAddrs: func() ([]net.IP, error) {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			return nil, err
		}
		ips := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				ips = append(ips, n.IP)
			}
		}
		return ips, nil
	},
}

// runHealthcheck implements `whatsapp-client healthcheck`. It loads the same
// configuration as the bridge (including the token file), but opens no
// session or database, creates no directory and never contacts WhatsApp.
// Exit code 0 only for a consistent 200 response with ready=true.
func runHealthcheck(args []string, getenv func(string) string, out io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(out, "healthcheck: usage: whatsapp-client healthcheck (takes no arguments)")
		return healthExitUnhealthy
	}
	cfg, err := loadConfig(getenv)
	if err != nil {
		fmt.Fprintf(out, "healthcheck: configuration error: %v\n", err)
		return healthExitUnhealthy
	}
	if _, _, err := applyOpenFilesLimit(cfg.MaxOpenFiles); err != nil {
		fmt.Fprintf(out, "healthcheck: failed: %v\n", err)
		return healthExitUnhealthy
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthcheckTimeout)
	defer cancel()
	addr, err := healthTarget(ctx, cfg.Host, cfg.Port, systemHealthNet)
	if err != nil {
		fmt.Fprintf(out, "healthcheck: failed: %s\n", healthErrorCategory(err))
		return healthExitUnhealthy
	}
	status, err := checkHealth(ctx, addr, cfg.Token)
	if err != nil {
		fmt.Fprintf(out, "healthcheck: failed: %s\n", healthErrorCategory(err))
		return healthExitUnhealthy
	}
	if !status.Ready {
		fmt.Fprintf(out, "healthcheck: not ready (rest=%t whatsapp=%s)\n", status.REST, status.WhatsApp)
		return healthExitUnhealthy
	}
	fmt.Fprintln(out, "healthcheck: ready")
	return healthExitReady
}

// healthTarget derives the address to query from WHATSAPP_BRIDGE_HOST and
// _PORT. There is no URL setting: only loopback, a wildcard bind (queried
// via loopback) or an address assigned to this host is accepted, so the
// token is never sent to another machine, even if DNS resolves the
// configured name elsewhere.
func healthTarget(ctx context.Context, host string, port int, hn healthNet) (string, error) {
	join := func(ip net.IP) string { return net.JoinHostPort(ip.String(), strconv.Itoa(port)) }
	if strings.EqualFold(host, "localhost") {
		return join(net.IPv4(127, 0, 0, 1)), nil
	}
	candidates := []net.IP{net.ParseIP(host)}
	if candidates[0] == nil {
		ips, err := hn.lookupIP(ctx, host)
		if err != nil {
			return "", errHealthTarget
		}
		candidates = ips
	}
	var local []net.IP
	for _, ip := range candidates {
		switch {
		case ip.IsLoopback():
			return join(ip), nil
		case ip.IsUnspecified() && ip.To4() != nil:
			return join(net.IPv4(127, 0, 0, 1)), nil
		case ip.IsUnspecified():
			return join(net.IPv6loopback), nil
		}
		if local == nil {
			addrs, err := hn.localAddrs()
			if err != nil {
				return "", errHealthTarget
			}
			local = addrs
		}
		for _, l := range local {
			if l.Equal(ip) {
				return join(ip), nil
			}
		}
	}
	return "", errHealthTarget
}

// checkHealth queries GET /api/health on addr (an IP:port from healthTarget)
// without proxies, redirects or keep-alive, with a bounded response size.
// It returns an error for every response that is not a consistent 200 or 503.
func checkHealth(ctx context.Context, addr, token string) (healthStatus, error) {
	dialer := &net.Dialer{}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", addr)
			},
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/api/health", nil)
	if err != nil {
		return healthStatus{}, errHealthTarget
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return healthStatus{}, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusServiceUnavailable:
	case http.StatusUnauthorized:
		return healthStatus{}, errHealthUnauthorized
	default:
		return healthStatus{}, errHealthStatus
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return healthStatus{}, errHealthBody
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxHealthResponseBytes+1))
	if err != nil {
		return healthStatus{}, err
	}
	if len(data) > maxHealthResponseBytes {
		return healthStatus{}, errHealthTooLarge
	}
	status, err := parseHealthBody(data)
	if err != nil {
		return healthStatus{}, err
	}
	if status.Ready != (resp.StatusCode == http.StatusOK) {
		return healthStatus{}, errHealthInconsistent
	}
	return status, nil
}

// parseHealthBody requires exactly the documented fields and rejects
// unknown states and contradictory combinations (fail closed).
func parseHealthBody(data []byte) (healthStatus, error) {
	var raw struct {
		Live          *bool   `json:"live"`
		REST          *bool   `json:"rest"`
		WhatsApp      *string `json:"whatsapp"`
		Ready         *bool   `json:"ready"`
		PolicyVersion *int    `json:"policy_version"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return healthStatus{}, errHealthBody
	}
	if _, err := dec.Token(); err != io.EOF {
		return healthStatus{}, errHealthBody
	}
	if raw.Live == nil || raw.REST == nil || raw.WhatsApp == nil || raw.Ready == nil || raw.PolicyVersion == nil {
		return healthStatus{}, errHealthBody
	}
	state := whatsappState(*raw.WhatsApp)
	switch state {
	case waConnecting, waPairing, waConnected, waDegraded, waDisconnected, waLoggedOut, waStopping:
	default:
		return healthStatus{}, errHealthBody
	}
	s := healthStatus{Live: *raw.Live, REST: *raw.REST, WhatsApp: state, Ready: *raw.Ready, PolicyVersion: *raw.PolicyVersion}
	if !s.Live || s.PolicyVersion != policySemanticsVersion || s.Ready != isReady(s.REST, s.WhatsApp) {
		return healthStatus{}, errHealthInconsistent
	}
	return s, nil
}

// healthErrorCategory maps errors to fixed words; no addresses or texts.
func healthErrorCategory(err error) string {
	switch {
	case errors.Is(err, errHealthTarget):
		return "invalid_target"
	case errors.Is(err, errHealthUnauthorized):
		return "unauthorized"
	case errors.Is(err, errHealthStatus), errors.Is(err, errHealthBody),
		errors.Is(err, errHealthInconsistent), errors.Is(err, errHealthTooLarge):
		return err.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		var nerr net.Error
		if errors.As(err, &nerr) && nerr.Timeout() {
			return "timeout"
		}
		return "connection_failed"
	}
}
