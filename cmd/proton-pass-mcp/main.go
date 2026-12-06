// Command proton-pass-mcp is the stdio MCP server for Proton Pass.
//
// One JSON message per line in each direction; nothing but JSON-RPC messages is written to
// standard output. The operator's configuration file is read on every call and never written;
// every tools/call appends one line to the audit log.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Ezopek/proton-pass-mcp/internal/live"
	"github.com/Ezopek/proton-pass-mcp/internal/mcp"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = "0.1.0-dev"

const (
	defaultConfig   = "~/.config/proton-pass-mcp/config.json"
	defaultAuditLog = "~/.local/state/proton-pass-mcp/audit.jsonl"

	minOTPValidityLow, minOTPValidityHigh = 4, 20 // seconds
	defaultMinOTPValidity                 = 4
)

// options are the command line. The browser options and the minimum TOTP validity belong to
// the login tool, which a later stage ports; they are validated here so that a command line
// that works today keeps working.
type options struct {
	config, auditLog         string
	cdpEndpoint, browserData string
	minOTPValidity           int
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func parseArgs(args []string, stderr io.Writer) (options, int) {
	fs := flag.NewFlagSet("proton-pass-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.StringVar(&o.config, "config", defaultConfig, "operator configuration file")
	fs.StringVar(&o.auditLog, "audit-log", defaultAuditLog, "audit log file")
	fs.StringVar(&o.cdpEndpoint, "cdp-endpoint", "", "DevTools endpoint of the browser, host:port")
	fs.StringVar(&o.browserData, "browser-user-data-dir", "", "user-data directory whose DevToolsActivePort file names the browser")
	minOTP := fs.String("min-otp-validity", strconv.Itoa(defaultMinOTPValidity),
		fmt.Sprintf("seconds a TOTP code must still be valid when login types it, a whole number from %d to %d", minOTPValidityLow, minOTPValidityHigh))
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return o, -1
		}
		return o, 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument\n")
		return o, 2
	}
	n, err := strconv.Atoi(*minOTP)
	if err != nil || strings.TrimLeft(*minOTP, "0123456789") != "" || n < minOTPValidityLow || n > minOTPValidityHigh {
		fmt.Fprintf(stderr, "-min-otp-validity: %q is not accepted: the minimum TOTP validity must be a whole number of seconds from %d to %d\n",
			*minOTP, minOTPValidityLow, minOTPValidityHigh)
		return o, 2
	}
	o.minOTPValidity = n
	if o.cdpEndpoint != "" && o.browserData != "" {
		fmt.Fprintln(stderr, "-browser-user-data-dir cannot be combined with -cdp-endpoint")
		return o, 2
	}
	return o, 0
}

// expand makes a path absolute, with a leading ~ replaced by the home directory.
func expand(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~"+string(filepath.Separator)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		p = filepath.Join(home, p[1:])
	}
	return filepath.Abs(p)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	o, code := parseArgs(args, stderr)
	switch code {
	case -1:
		return 0
	case 0:
	default:
		return code
	}
	auditPath, err := expand(o.auditLog)
	if err != nil {
		fmt.Fprintln(stderr, "audit log path:", err)
		return 2
	}
	configPath, err := expand(o.config)
	if err != nil {
		fmt.Fprintln(stderr, "configuration path:", err)
		return 2
	}
	// The server always asks for the community backend, as the Python server does.
	c := live.BuildCore(live.Settings{ConfigPath: configPath, LiveBackend: live.CommunityBackend, MinOTPValiditySeconds: o.minOTPValidity},
		backendBinding(stderr))
	srv, err := mcp.New(mcp.Options{Version: version, AuditPath: auditPath, Core: c})
	if err != nil {
		fmt.Fprintln(stderr, "server:", err)
		return 1
	}
	if err := mcp.Serve(ctx, srv, &mcp.StrictTransport{In: stdin, Out: stdout}); err != nil && ctx.Err() == nil {
		fmt.Fprintln(stderr, "server stopped:", err)
		return 1
	}
	return 0
}
