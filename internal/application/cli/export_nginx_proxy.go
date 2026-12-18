package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/swarm-deploy/cloud-secrets/internal/application/cli/framework"
)

type exportNginxProxyCommand struct{}

func newExportNginxProxyCommand() *exportNginxProxyCommand {
	return &exportNginxProxyCommand{}
}

func (*exportNginxProxyCommand) Definition() framework.Definition {
	return framework.Definition{
		Name: "export-nginx-proxy",
		Description: "Export certs-* from /run/secrets to /etc/nginx/certs by DNS SAN. " +
			"*.example.org becomes example.org. " +
			"Other mount names are used as aliases.",
	}
}

func (*exportNginxProxyCommand) Run(ctx context.Context, _ *framework.Execution) error {
	return exportNginxProxy(ctx, "/run/secrets", "/etc/nginx/certs")
}

func exportNginxProxy(ctx context.Context, source, destination string) error {
	secrets, err := os.ReadDir(source)
	if err != nil {
		return fmt.Errorf("list certificate secrets: %w", err)
	}
	if len(secrets) == 0 {
		return errors.New("no certificate secrets mounted")
	}

	// Stage the whole batch on the destination filesystem before replacing any live files.
	stage, err := os.MkdirTemp(destination, ".export-")
	if err != nil {
		return fmt.Errorf("prepare certificate export: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(stage); cleanupErr != nil {
			slog.ErrorContext(ctx, "remove staged certificates", slog.Any("error", cleanupErr))
		}
	}()

	root, err := os.OpenRoot(stage)
	if err != nil {
		return fmt.Errorf("open staging directory: %w", err)
	}
	defer root.Close()

	owners := make(map[string]string)
	for _, secret := range secrets {
		if err = stageCertificate(source, root, secret.Name(), owners); err != nil {
			return fmt.Errorf("export %q: %w", secret.Name(), err)
		}
	}

	names := slices.Sorted(maps.Keys(owners))
	for _, name := range names {
		if err = checkTargets(destination, name); err != nil {
			return err
		}
	}
	for _, target := range names {
		for _, name := range certificateFiles(target) {
			if err = os.Rename(filepath.Join(stage, name), filepath.Join(destination, name)); err != nil {
				return fmt.Errorf("publish %q: %w", name, err)
			}
		}
		slog.InfoContext(ctx, "exported nginx-proxy certificate",
			slog.String("secret", owners[target]), slog.String("name", target))
	}
	return nil
}

func certificateFiles(name string) [2]string {
	return [2]string{name + ".key", name + ".crt"}
}

func checkTargets(destination, name string) error {
	for _, file := range certificateFiles(name) {
		path := filepath.Join(destination, file)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("cannot replace non-regular file %q", path)
		}
	}
	return nil
}

func stageCertificate(source string, stage *os.Root, name string, owners map[string]string) error {
	const fileMode = 0o600

	bundle, err := os.ReadFile(filepath.Join(source, name))
	if err != nil {
		return err
	}
	cert, err := splitCertificate(bundle)
	if err != nil {
		return err
	}
	names, err := cert.exportNames(name)
	if err != nil {
		return err
	}
	for _, target := range names {
		if other, ok := owners[target]; ok {
			return fmt.Errorf("name %q conflicts with %q, set a distinct target without the certs- prefix", target, other)
		}
		owners[target] = name
		if err = stage.WriteFile(target+".crt", cert.chain, fileMode); err != nil {
			return err
		}
		if err = stage.WriteFile(target+".key", cert.key, fileMode); err != nil {
			return err
		}
	}
	return nil
}

type proxyCertificate struct {
	chain, key []byte
	domains    []string
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (c proxyCertificate) exportNames(mount string) ([]string, error) {
	// Swarm exposes the target filename only. Keep explicit aliases for custom CERT_NAME values.
	if !strings.HasPrefix(mount, "certs-") {
		return []string{mount}, nil
	}
	if len(c.domains) == 0 {
		return nil, errors.New("certificate has no DNS SANs, set an explicit secret target")
	}

	names := make([]string, 0, len(c.domains))
	for _, domain := range c.domains {
		// nginx-proxy looks for the parent domain when an exact match is absent.
		name := strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(domain), "."), "*.")
		for label := range strings.SplitSeq(name, ".") {
			if !dnsLabel.MatchString(label) {
				return nil, fmt.Errorf("invalid DNS SAN %q", domain)
			}
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func splitCertificate(bundle []byte) (proxyCertificate, error) {
	var cert proxyCertificate
	var chain bytes.Buffer
	for data := bytes.TrimSpace(bundle); len(data) > 0; {
		block, rest := pem.Decode(data)
		// pem.Decode can skip a broken block or unexpected text before the next valid one.
		begin := []byte("-----BEGIN ")
		if block == nil || !bytes.HasPrefix(data, begin) || bytes.Count(data[:len(data)-len(rest)], begin) != 1 {
			return proxyCertificate{}, errors.New("invalid certificate PEM")
		}
		data = bytes.TrimSpace(rest)
		if block.Type == "CERTIFICATE" {
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return proxyCertificate{}, fmt.Errorf("invalid X.509 certificate: %w", err)
			}
			if chain.Len() == 0 {
				cert.domains = leaf.DNSNames
			}
			if err = pem.Encode(&chain, block); err != nil {
				return proxyCertificate{}, fmt.Errorf("encode certificate: %w", err)
			}
			continue
		}
		if len(data) != 0 {
			return proxyCertificate{}, errors.New("expected a certificate chain followed by one private key")
		}
		key := pem.EncodeToMemory(block)
		if _, err := tls.X509KeyPair(chain.Bytes(), key); err != nil {
			return proxyCertificate{}, errors.New("invalid certificate or mismatched private key")
		}
		cert.chain, cert.key = chain.Bytes(), key
		return cert, nil
	}
	return proxyCertificate{}, errors.New("missing private key")
}
