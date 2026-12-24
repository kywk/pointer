// Command pointer-cli collects public intelligence on a connected host and
// packs it for an isolated network. It never sees company data.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"pointer/server/internal/bundle"
	"pointer/server/internal/intelligence"
	"pointer/server/internal/mirror"
	"pointer/server/internal/platform"
)

var version = "dev"

const usage = `usage:
  pointer-cli key create --private FILE --public FILE
  pointer-cli sources
  pointer-cli bundle create --state DIR --key FILE|- --out FILE [--mode full|incremental] [--base VERSION] [--sources FILE] [--allow-stale]
  pointer-cli bundle inspect --public FILE BUNDLE
  pointer-cli version`

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "pointer-cli:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	command := func(words ...string) bool {
		return len(args) >= len(words) && slices.Equal(args[:len(words)], words)
	}
	switch {
	case command("key", "create"):
		return createKey(args[2:])
	case command("sources"):
		_, err := os.Stdout.Write(mirror.Defaults)
		return err
	case command("bundle", "create"):
		return create(ctx, args[2:])
	case command("bundle", "inspect"):
		return inspect(ctx, args[2:])
	case command("version"):
		fmt.Println(version)
		return nil
	}
	return errors.New(usage)
}

func parse(name string, args []string, define func(*flag.FlagSet), rest int) (*flag.FlagSet, error) {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	define(f)
	if err := f.Parse(args); err != nil {
		return nil, errors.New("invalid options")
	}
	if f.NArg() != rest {
		return nil, errors.New(usage)
	}
	return f, nil
}

// createKey refuses to replace a file, since a lost key cannot be recovered.
func createKey(args []string) error {
	var private, public string
	if _, err := parse("key create", args, func(f *flag.FlagSet) {
		f.StringVar(&private, "private", "", "file for the signing key, readable by its owner only")
		f.StringVar(&public, "public", "", "file for the public key, which the isolated site trusts")
	}, 0); err != nil {
		return err
	}
	if private == "" || public == "" {
		return errors.New("--private and --public are required")
	}
	open, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	secretText, err := bundle.PrivatePEM(secret)
	if err != nil {
		return err
	}
	openText, err := bundle.PublicPEM(open)
	if err != nil {
		return err
	}
	if err = write(private, secretText, 0o600); err != nil {
		return err
	}
	if err = write(public, openText, 0o644); err != nil {
		return err
	}
	fmt.Println("fingerprint", bundle.Fingerprint(open))
	return nil
}

func write(path string, body []byte, mode os.FileMode) error {
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = out.Write(body)
	return errors.Join(err, out.Close())
}

// signingKey reads the key from a file that nobody else can read, or from
// standard input, so that a secret store can hand it over without a file.
func signingKey(path string) (ed25519.PrivateKey, error) {
	in := os.Stdin
	if path != "-" {
		var err error
		if in, err = os.Open(path); err != nil {
			return nil, err
		}
		defer in.Close()
		info, err := in.Stat()
		if err != nil {
			return nil, err
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("other accounts can read the signing key. Run chmod 600 on it first")
		}
	}
	text, err := io.ReadAll(io.LimitReader(in, 1<<16))
	if err != nil {
		return nil, err
	}
	return bundle.ParsePrivate(text)
}

func readSources(path string) (sources []bundle.Source, err error) {
	text := mirror.Defaults
	if path != "" {
		if text, err = os.ReadFile(path); err != nil {
			return nil, err
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&sources); err != nil {
		return nil, errors.New("the source list is not valid, compare it with the output of pointer-cli sources")
	}
	seen := map[string]bool{}
	for _, s := range sources {
		if !intelligence.ValidSource(s) || seen[s.Kind+" "+s.URL] || seen[s.Name] {
			return nil, fmt.Errorf("source %q needs a unique name, a known kind and a unique HTTPS address", s.Name)
		}
		seen[s.Kind+" "+s.URL], seen[s.Name] = true, true
	}
	if len(sources) == 0 {
		return nil, errors.New("the source list is empty")
	}
	return sources, nil
}

func create(ctx context.Context, args []string) error {
	var state, key, out, mode, list string
	var base int64
	var stale bool
	f, err := parse("bundle create", args, func(f *flag.FlagSet) {
		f.StringVar(&state, "state", "", "directory that keeps the collected intelligence between runs")
		f.StringVar(&key, "key", "", "signing key file, or - for standard input")
		f.StringVar(&out, "out", "", "bundle file to write")
		f.StringVar(&mode, "mode", "full", "full or incremental")
		f.Int64Var(&base, "base", 0, "version that the isolated site has, by default the last bundle")
		f.StringVar(&list, "sources", "", "source list in place of the built-in one")
		f.BoolVar(&stale, "allow-stale", false, "use earlier data of sources that cannot be read")
	}, 0)
	if err != nil {
		return err
	}
	based := false
	f.Visit(func(f *flag.Flag) { based = based || f.Name == "base" })
	switch {
	case state == "" || key == "" || out == "":
		return errors.New("--state, --key and --out are required")
	case mode != "full" && mode != "incremental":
		return errors.New("--mode is full or incremental")
	case mode == "full" && based:
		return errors.New("--base belongs to an incremental bundle")
	case based && base < 1:
		return errors.New("--base is the version of an earlier bundle")
	}
	if _, err = os.Stat(out); err == nil {
		return errors.New("the output file exists already")
	}
	// Read the key first. A long download must not fail at its last step.
	secret, err := signingKey(key)
	if err != nil {
		return err
	}
	sources, err := readSources(list)
	if err != nil {
		return err
	}
	outbound, err := platform.NewOutbound()
	if err != nil {
		return err
	}
	store, err := mirror.Open(state)
	if err != nil {
		return err
	}
	defer store.Close()
	// Archives are unpacked beside the collection. A container has no other
	// place that an ordinary account may write to.
	if os.Getenv("TMPDIR") == "" {
		os.Setenv("TMPDIR", state)
	}
	if mode == "incremental" && !based {
		if base = store.Version(); base == 0 {
			return errors.New("there is no earlier bundle, so make a full one first")
		}
	}
	m, err := store.Create(ctx, intelligence.NewCollector(outbound), mirror.Request{Sources: sources, Base: base, AllowStale: stale, Key: secret, Out: out,
		Pauses: []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute},
		Log:    func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }})
	if err != nil {
		return err
	}
	return describe(m)
}

func inspect(ctx context.Context, args []string) error {
	var public string
	f, err := parse("bundle inspect", args, func(f *flag.FlagSet) {
		f.StringVar(&public, "public", "", "public key of the expected signer")
	}, 1)
	if err != nil {
		return err
	}
	text, err := os.ReadFile(public)
	if err != nil {
		return err
	}
	key, err := bundle.ParsePublic(text)
	if err != nil {
		return err
	}
	in, err := os.Open(f.Arg(0))
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	r, err := bundle.Open(in, info.Size(), func(fingerprint string) (ed25519.PublicKey, error) {
		if fingerprint != bundle.Fingerprint(key) {
			return nil, bundle.ErrSigner
		}
		return key, nil
	})
	if err != nil {
		return err
	}
	if err = r.Verify(ctx); err != nil {
		return err
	}
	return describe(r.Manifest)
}

func describe(m bundle.Manifest) error {
	type source struct {
		Name        string    `json:"name"`
		CoveredTo   time.Time `json:"coveredTo"`
		CollectedAt time.Time `json:"collectedAt"`
		Documents   int       `json:"documents"`
	}
	out := struct {
		Version   int64     `json:"version"`
		Base      int64     `json:"base"`
		CreatedAt time.Time `json:"createdAt"`
		Signer    string    `json:"signer"`
		Sources   []source  `json:"sources"`
	}{m.Version, m.Base, m.CreatedAt, m.Signer, nil}
	for _, s := range m.Sources {
		out.Sources = append(out.Sources, source{s.Name, s.CoveredTo, s.CollectedAt, s.Documents})
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(out)
}
