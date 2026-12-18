package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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

func testPEM(t *testing.T) (cert, key []byte) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

func TestExportNginxProxy(t *testing.T) {
	source, dest := t.TempDir(), t.TempDir()
	intermediate, _ := testPEM(t)
	for _, step := range []string{"initial", "rotation"} {
		t.Run(step, func(t *testing.T) {
			leaf, key := testPEM(t)
			chain := bytes.Join([][]byte{leaf, intermediate}, nil)
			for _, name := range []string{"api.example.com", "www.example.com"} {
				require.NoError(t, os.WriteFile(filepath.Join(source, name), bytes.Join([][]byte{chain, key}, nil), 0o600))
			}
			require.NoError(t, exportNginxProxy(t.Context(), source, dest))
			for _, name := range []string{"api.example.com", "www.example.com"} {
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
