package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/mdp/qrterminal"
	"go.mau.fi/whatsmeow"
)

var errPairingTerminal = errors.New("pairing requires an interactive terminal")

// isInteractiveTerminal reports whether f is a character device (a TTY).
// Redirected output (files, pipes, `docker logs`) is not.
func isInteractiveTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// qrSource is the part of whatsmeow.Client used for pairing.
type qrSource interface {
	GetQRChannel(ctx context.Context) (<-chan whatsmeow.QRChannelItem, error)
	Connect() error
}

// pairWithQRCode shows QR codes on out, which must be an interactive
// terminal. The QR data is never passed to the logger, so it cannot end up
// in log files or `docker logs`.
func pairWithQRCode(ctx context.Context, client qrSource, out io.Writer) error {
	qrCtx, cancel := context.WithTimeout(ctx, pairingTimeout)
	defer cancel()
	qrChan, err := client.GetQRChannel(qrCtx)
	if err != nil {
		return err
	}
	if err := client.Connect(); err != nil {
		return err
	}
	appLog.Info("pairing_started")
	for {
		select {
		case <-qrCtx.Done():
			return qrCtx.Err()
		case evt, ok := <-qrChan:
			if !ok {
				return errors.New("pairing ended without success")
			}
			switch evt.Event {
			case "code":
				fmt.Fprintln(out, "\nScan this QR code with WhatsApp (Settings > Linked devices):")
				qrterminal.GenerateHalfBlock(evt.Code, qrterminal.L, out)
				appLog.Info("pairing_qr_displayed")
			case "success":
				appLog.Info("pairing_succeeded")
				return nil
			case "timeout":
				return context.DeadlineExceeded
			default:
				// Library event names are constants such as "err-client-outdated".
				appLog.Warn("pairing_event", "qr_event", evt.Event)
				return errors.New("pairing failed")
			}
		}
	}
}

// startSession connects an already paired device without any terminal
// (Docker, systemd, automatic restarts). Only an unpaired device needs an
// interactive terminal for the QR code; without one, no connection to
// WhatsApp is attempted at all.
func startSession(ctx context.Context, client qrSource, paired, terminal bool, out io.Writer) error {
	if paired {
		return client.Connect()
	}
	if !terminal {
		return errPairingTerminal
	}
	return pairWithQRCode(ctx, client, out)
}

// waitConnected waits for the Connected event (signalled on connected) or
// until the client reports a connection, bounded by timeout and ctx.
// The connection itself keeps running in whatsmeow's own background context.
func waitConnected(ctx context.Context, connected <-chan struct{}, isConnected func() bool, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	poll := time.NewTicker(250 * time.Millisecond)
	defer poll.Stop()
	for {
		if isConnected() {
			return nil
		}
		select {
		case <-connected:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return context.DeadlineExceeded
		case <-poll.C:
		}
	}
}

// sessionDisconnector is the only session operation used during shutdown.
// It deliberately excludes Logout: a normal shutdown must keep the linked device.
type sessionDisconnector interface {
	Disconnect()
}

type shutdownResult struct {
	Forced   bool // in-flight requests did not finish in time and were cancelled
	Duration time.Duration
}

// gracefulShutdown stops accepting requests, lets in-flight requests finish
// within timeout, then cancels remaining operations (cancelOps cancels the
// server's base context, which aborts whatsmeow and SQLite calls), closes the
// server, disconnects the WhatsApp socket without logging out and runs the
// closers (databases, directory handles).
func gracefulShutdown(srv *http.Server, cancelOps context.CancelFunc, session sessionDisconnector, timeout time.Duration, closers ...func() error) shutdownResult {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	forced := false
	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil {
			forced = true
		}
	}
	cancelOps()
	if srv != nil && forced {
		srv.Close()
	}
	if session != nil {
		session.Disconnect()
	}
	for _, c := range closers {
		if c != nil {
			_ = c()
		}
	}
	return shutdownResult{Forced: forced, Duration: time.Since(start)}
}
