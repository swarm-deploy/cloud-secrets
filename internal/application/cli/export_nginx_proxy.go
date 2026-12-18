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
	"os"
	"path/filepath"

	"github.com/swarm-deploy/cloud-secrets/internal/application/cli/framework"
)

type exportNginxProxyCommand struct{}

func newExportNginxProxyCommand() *exportNginxProxyCommand {
	return &exportNginxProxyCommand{}
}

func (*exportNginxProxyCommand) Definition() framework.Definition {
	return framework.Definition{
		Name:        "export-nginx-proxy",
		Description: "Export mounted PEM secrets to the nginx-proxy certificate volume",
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

	for _, secret := range secrets {
		if err = checkTargets(destination, secret.Name()); err != nil {
			return err
		}
		if err = stageCertificate(source, root, secret.Name()); err != nil {
			return fmt.Errorf("export %q: %w", secret.Name(), err)
		}
	}

	for _, secret := range secrets {
		for _, name := range certificateFiles(secret.Name()) {
			if err = os.Rename(filepath.Join(stage, name), filepath.Join(destination, name)); err != nil {
				return fmt.Errorf("publish %q: %w", name, err)
			}
		}
		slog.InfoContext(ctx, "exported nginx-proxy certificate", slog.String("name", secret.Name()))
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

func stageCertificate(source string, stage *os.Root, name string) error {
	const fileMode = 0o600

	bundle, err := os.ReadFile(filepath.Join(source, name))
	if err != nil {
		return err
	}
	chain, key, err := splitCertificate(bundle)
	if err != nil {
		return err
	}
	if err = stage.WriteFile(name+".crt", chain, fileMode); err != nil {
		return err
	}
	return stage.WriteFile(name+".key", key, fileMode)
}

func splitCertificate(bundle []byte) ([]byte, []byte, error) {
	var chain bytes.Buffer
	for data := bytes.TrimSpace(bundle); len(data) > 0; {
		block, rest := pem.Decode(data)
		// pem.Decode can skip a broken block or unexpected text before the next valid one.
		begin := []byte("-----BEGIN ")
		if block == nil || !bytes.HasPrefix(data, begin) || bytes.Count(data[:len(data)-len(rest)], begin) != 1 {
			return nil, nil, errors.New("invalid certificate PEM")
		}
		data = bytes.TrimSpace(rest)
		if block.Type == "CERTIFICATE" {
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return nil, nil, fmt.Errorf("invalid X.509 certificate: %w", err)
			}
			if err := pem.Encode(&chain, block); err != nil {
				return nil, nil, fmt.Errorf("encode certificate: %w", err)
			}
			continue
		}
		if len(data) != 0 {
			return nil, nil, errors.New("expected a certificate chain followed by one private key")
		}
		key := pem.EncodeToMemory(block)
		if _, err := tls.X509KeyPair(chain.Bytes(), key); err != nil {
			return nil, nil, errors.New("invalid certificate or mismatched private key")
		}
		return chain.Bytes(), key, nil
	}
	return nil, nil, errors.New("missing private key")
}
