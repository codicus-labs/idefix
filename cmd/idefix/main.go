// Command idefix is a mock OpenID Connect provider configured by one file.
//
//	idefix [-config file]              run the provider
//	idefix [-config file] healthcheck  check a running provider, exit 0 or 1
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/codicus-labs/idefix/internal/config"
	"github.com/codicus-labs/idefix/internal/jwt"
	"github.com/codicus-labs/idefix/internal/server"
)

// Set by the release build; see .goreleaser.yaml.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(cli(os.Args[1:], os.LookupEnv, os.Stdout, os.Stderr))
}

// cli runs idefix with the command line args and returns the exit code.
func cli(args []string, env config.Env, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("idefix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage:
  idefix [-config file]              run the provider
  idefix [-config file] healthcheck  check the running provider's /healthz, exit 0 or 1

Without -config the config is IDEFIX_CONFIG_YAML, else the file IDEFIX_CONFIG,
else idefix.yaml. IDEFIX_ISSUER, IDEFIX_LISTEN and IDEFIX_BACKCHANNEL_URL
override the options of the same name.

`)
		fs.PrintDefaults()
	}
	path := fs.String("config", "", "path to the config file (default: see above)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	parse := func(args []string) int {
		switch err := fs.Parse(args); {
		case errors.Is(err, flag.ErrHelp):
			return 0
		case err != nil:
			return 2
		}
		return -1
	}
	if code := parse(args); code >= 0 {
		return code
	}
	command := ""
	if fs.NArg() > 0 {
		command = fs.Arg(0)
		// Flags may follow the command too.
		if code := parse(fs.Args()[1:]); code >= 0 {
			return code
		}
	}
	if *showVersion {
		fmt.Fprintf(stdout, "idefix %s (commit %s, %s)\n", version, commit, date)
		return 0
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return 2
	}

	switch command {
	case "":
		if err := run(*path, env); err != nil {
			slog.Error("idefix failed", "err", err)
			return 1
		}
		return 0
	case "healthcheck":
		if err := healthcheck(*path, env); err != nil {
			fmt.Fprintln(stderr, "idefix unhealthy:", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "idefix: unknown command %q\n\n", command)
		fs.Usage()
		return 2
	}
}

func run(path string, env config.Env) error {
	cfg, err := config.Load(path, env)
	if err != nil {
		return err
	}
	sg, err := jwt.New(cfg.SigningKeyFile)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.New(cfg, sg).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()

	attrs := []any{"version", version, "addr", cfg.Listen, "issuer", cfg.Issuer}
	if cfg.BackchannelURL != "" {
		attrs = append(attrs, "backchannel_url", cfg.BackchannelURL)
	}
	slog.Info("idefix listening", append(attrs, "clients", len(cfg.Clients), "users", len(cfg.Users))...)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// healthcheck asks the provider that runs with the same config for its
// /healthz, at the listen address, as container health checks do.
func healthcheck(path string, env config.Env) error {
	cfg, err := config.Load(path, env)
	if err != nil {
		return err
	}
	urls, err := healthURLs(cfg.Listen, cfg.Issuer)
	if err != nil {
		return err
	}
	client := &http.Client{
		// Straight to the listener, never through HTTP_PROXY.
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		// Only the listener's own answer counts.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// The tries share 3 seconds.
	timeout := 3 * time.Second / time.Duration(len(urls))
	var errs []error
	for _, u := range urls {
		err := get(client, u, timeout)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func get(client *http.Client, u string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", u, res.Status)
	}
	return nil
}

// healthURLs are the /healthz URLs of a provider listening on listen, below
// the issuer's path. If it listens on all interfaces, they are on both
// loopback addresses, as the listener may be IPv4, IPv6 or both.
func healthURLs(listen, issuer string) ([]string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("listen %q: %w", listen, err)
	}
	n, err := net.LookupPort("tcp", port)
	if err != nil {
		return nil, fmt.Errorf("listen %q: %w", listen, err)
	}
	if n == 0 {
		return nil, fmt.Errorf("listen %q: port 0 picks a random port, which the healthcheck cannot know; set a fixed port", listen)
	}
	hosts := []string{host}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		hosts = []string{"127.0.0.1", "::1"}
	}
	iss, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	var urls []string
	for _, h := range hosts {
		u := *iss
		u.Scheme, u.User, u.Host = "http", nil, net.JoinHostPort(h, strconv.Itoa(n))
		urls = append(urls, u.JoinPath("healthz").String())
	}
	return urls, nil
}
