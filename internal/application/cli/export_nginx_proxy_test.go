package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testPEM(t *testing.T, domains ...string) (cert, key []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{DNSNames: domains, SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

func TestExportNginxProxy(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	intermediate, _ := testPEM(t, "ignore.example.org")
	for _, step := range []string{"initial", "rotation"} {
		t.Run(step, func(t *testing.T) {
			leaf, key := testPEM(t, "*.Example.com", "example.com", "www.example.org.")
			chain := bytes.Join([][]byte{leaf, intermediate}, nil)
			bundle := bytes.Join([][]byte{chain, key}, nil)
			require.NoError(t, os.WriteFile(filepath.Join(source, "certs-site"), bundle, 0o600))
			require.NoError(t, exportNginxProxy(t.Context(), source, dest))
			files, err := os.ReadDir(dest)
			require.NoError(t, err)
			require.Len(t, files, 4)
			for _, name := range []string{"example.com", "www.example.org"} {
				for suffix, expected := range map[string][]byte{".crt": chain, ".key": key} {
					path := filepath.Join(dest, name+suffix)
					data, err := os.ReadFile(path)
					require.NoError(t, err)
					assert.True(t, bytes.Equal(expected, data), "unexpected %s contents", suffix)
					info, err := os.Stat(path)
					require.NoError(t, err)
					assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
				}
			}
		})
	}
}

func TestExportNginxProxyInvalidInput(t *testing.T) {
	leaf, key := testPEM(t)
	_, otherKey := testPEM(t)
	for _, tc := range []struct {
		name   string
		bundle []byte
	}{
		{"missing key", leaf},
		{"missing certificate", key},
		{"mismatched key", bytes.Join([][]byte{leaf, otherKey}, nil)},
		{"broken intermediate", bytes.Join([][]byte{leaf, []byte("-----BEGIN CERTIFICATE-----\nbad\n"), key}, nil)},
		{"extra key", bytes.Join([][]byte{leaf, key, key}, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, dest := t.TempDir(), t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(source, "a"), bytes.Join([][]byte{leaf, key}, nil), 0o400))
			require.NoError(t, os.WriteFile(filepath.Join(source, "b"), tc.bundle, 0o400))
			require.NoError(t, os.WriteFile(filepath.Join(dest, "a.key"), []byte("old"), 0o600))
			err := exportNginxProxy(t.Context(), source, dest)
			require.ErrorContains(t, err, "export \"b\"")
			assert.NotContains(t, err.Error(), "-----BEGIN")
			assert.FileExists(t, filepath.Join(dest, "a.key"))
			old, err := os.ReadFile(filepath.Join(dest, "a.key"))
			require.NoError(t, err)
			assert.Equal(t, "old", string(old))
			files, err := os.ReadDir(dest)
			require.NoError(t, err)
			assert.Len(t, files, 1)
		})
	}
}

func TestExportNginxProxyBlockedDestination(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	require.ErrorContains(t, exportNginxProxy(t.Context(), source, dest), "no certificate secrets")
	leaf, key := testPEM(t)
	require.NoError(t, os.WriteFile(filepath.Join(source, "site"), bytes.Join([][]byte{leaf, key}, nil), 0o400))
	require.NoError(t, os.Mkdir(filepath.Join(dest, "site.crt"), 0o700))
	require.ErrorContains(t, exportNginxProxy(t.Context(), source, dest), "site.crt")
	assert.NoFileExists(t, filepath.Join(dest, "site.key"))
}

func TestProxyCertificateNames(t *testing.T) {
	for _, tc := range []struct {
		name, mount   string
		domains, want []string
	}{
		{"wildcard", "certs-site", []string{"*.example.org"}, []string{"example.org"}},
		{"nested wildcard", "certs-site", []string{"*.internal.example.org"}, []string{"internal.example.org"}},
		{"explicit alias", "apex", []string{"example.org"}, []string{"apex"}},
		{"no DNS SAN", "certs-site", nil, nil},
		{"traversal", "certs-site", []string{"../../other"}, nil},
		{"invalid wildcard", "certs-site", []string{"www.*.org"}, nil},
		{"empty label", "certs-site", []string{"bad..org"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := (proxyCertificate{domains: tc.domains}).exportNames(tc.mount)
			if tc.want == nil {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestExportNginxProxyNameConflict(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	for mount, domain := range map[string]string{"certs-apex": "example.org", "certs-wildcard": "*.example.org"} {
		cert, key := testPEM(t, domain)
		require.NoError(t, os.WriteFile(filepath.Join(source, mount), bytes.Join([][]byte{cert, key}, nil), 0o400))
	}
	path := filepath.Join(dest, "example.org.key")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o600))
	err := exportNginxProxy(t.Context(), source, dest)
	require.ErrorContains(t, err, "example.org")
	assert.ErrorContains(t, err, "certs-apex")
	assert.ErrorContains(t, err, "certs-wildcard")
	old, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "old", string(old))
	assert.NoFileExists(t, filepath.Join(dest, "example.org.crt"))

	require.NoError(t, os.Rename(filepath.Join(source, "certs-apex"), filepath.Join(source, "apex")))
	require.NoError(t, exportNginxProxy(t.Context(), source, dest))
	for target, host := range map[string]string{"apex": "example.org", "example.org": "api.example.org"} {
		cert, err := tls.LoadX509KeyPair(filepath.Join(dest, target+".crt"), filepath.Join(dest, target+".key"))
		require.NoError(t, err)
		require.NoError(t, cert.Leaf.VerifyHostname(host))
	}
}
