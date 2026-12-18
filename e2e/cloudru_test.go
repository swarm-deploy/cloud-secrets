package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/google/uuid"
	dock "github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru/certificateapi"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	"github.com/swarm-deploy/cloud-secrets/internal/sync"
	"github.com/swarm-deploy/dockertester"
)

func TestCloudRUCertificates(t *testing.T) {
	for _, key := range []string{"CLOUDRU_PROJECT_ID", "CLOUDRU_IAM_CLIENT_ID", "CLOUDRU_IAM_CLIENT_SECRET"} {
		if os.Getenv(key) == "" {
			t.Skipf("set %s to run Cloud.ru Certificate Manager E2E", key)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	var cfg cloudru.Config
	require.NoError(t, env.ParseWithOptions(&cfg, env.Options{Prefix: "CLOUDRU_"}))
	cfg.CertificateManager.Enabled = true
	provider, err := cloudru.NewProvider(ctx, cfg)
	require.NoError(t, err)

	name := "cs-e2e-" + uuid.NewString()[:12]
	domain := name + ".example.com"
	data, leaf := newCertificate(t, domain)
	cert, err := provider.CreateCertificate(ctx, name, data)
	require.NoError(t, err)
	require.NotEmpty(t, cert.ID)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		require.NoError(t, provider.DeleteCertificate(cleanup, cert.ID), "delete test certificate %s", cert.ID)
		t.Logf("Deleted test certificate %s", name)
	})
	t.Logf("Imported test certificate %s", name)

	original := http.DefaultTransport
	http.DefaultTransport = &certificateFieldProbe{RoundTripper: original, t: t, prefix: "/v1/certificate/" + url.PathEscape(cert.ID) + "/"}
	defer func() { http.DefaultTransport = original }()

	source := &testCertificateSource{Provider: provider, name: "certs-" + name, fullPath: "certificate-manager/" + cert.ID}
	var swarm *sync.Synchronizer
	if os.Getenv("CS_E2E") == "1" {
		swarm = certificateSwarm(t, ctx, source)
	}

	first := source.waitVersion(t, ctx, "")
	require.Equal(t, domain, first.Labels["certificate.domains"])
	require.Equal(t, source.name, first.Path)
	source.leaf = leaf
	if swarm == nil {
		_, err = source.GetSecretPayload(ctx, first)
		require.NoError(t, err)
	} else {
		result, syncErr := swarm.Sync(ctx)
		require.NoError(t, syncErr)
		require.Equal(t, 1, result.Created)
		result, syncErr = swarm.Sync(ctx)
		require.NoError(t, syncErr)
		require.Equal(t, 1, result.Skipped)
	}
	require.Equal(t, 1, source.reads)

	t.Run("rotate", func(t *testing.T) {
		nextData, nextLeaf := newCertificate(t, domain)
		version, createErr := provider.CreateCertificateVersion(ctx, cert.ID, nextData)
		require.NoError(t, createErr)
		require.NotEmpty(t, version.ID.String())
		next := source.waitVersion(t, ctx, cert.ID+"-"+version.ID.String())
		require.NotEqual(t, first.VersionID, next.VersionID)
		require.Equal(t, first.Path, next.Path)
		source.leaf = nextLeaf
		if swarm == nil {
			_, readErr := source.GetSecretPayload(ctx, next)
			require.NoError(t, readErr)
		} else {
			result, syncErr := swarm.Sync(ctx)
			require.NoError(t, syncErr)
			require.Equal(t, 1, result.Updated)
		}
		require.Equal(t, 2, source.reads)
	})
}

// Restrict synchronization to the certificate imported by this test, even in a shared project.
type testCertificateSource struct {
	contracts.Provider
	name, fullPath string
	leaf           []byte
	reads          int
}

func (s *testCertificateSource) ListSecrets(ctx context.Context) (map[string]contracts.Secret, error) {
	secrets, err := s.Provider.ListSecrets(ctx)
	if err != nil {
		return nil, err
	}
	secret, ok := secrets[s.name]
	if !ok {
		return map[string]contracts.Secret{}, nil
	}
	if secret.FullPath != s.fullPath || secret.Labels["type"] != "certificate" {
		return nil, fmt.Errorf("unexpected source for test certificate %q", s.name)
	}
	return map[string]contracts.Secret{s.name: secret}, nil
}

func (s *testCertificateSource) waitVersion(t *testing.T, ctx context.Context, version string) contracts.Secret {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		secrets, err := s.ListSecrets(ctx)
		require.NoError(t, err, "list Cloud.ru secrets and certificates")
		secret, found := secrets[s.name]
		if found && (version == "" || secret.VersionID == version) {
			return secret
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %s version %q, got %q: %v", s.name, version, secret.VersionID, ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

func (s *testCertificateSource) GetSecretPayload(ctx context.Context, secret contracts.Secret) ([]byte, error) {
	s.reads++
	bundle, err := s.Provider.GetSecretPayload(ctx, secret)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(bundle, bundle)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(s.leaf, pair.Certificate[0]) {
		return nil, fmt.Errorf("unexpected leaf certificate for %s", secret.VersionID)
	}
	return bundle, nil
}

func certificateSwarm(t *testing.T, ctx context.Context, source *testCertificateSource) *sync.Synchronizer {
	t.Helper()
	client, err := dock.New(dock.FromEnv, dock.WithAPIVersionFromEnv())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	secrets := dockertester.NewSecretTester(client)
	secrets.RequireNotExists(ctx, t, source.name)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, secrets.DeleteByLabels(cleanup, map[string]string{
			"external_path": source.fullPath, "logical_path": source.name, "cloud-secrets.secret.managed": "true",
		}))
	})
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "cloudru_e2e"})
	return sync.NewSynchronizer(engine.NewDockerClient(client, group.Docker), source, group.Secrets, false, secretname.FolderDelimiterDash)
}

func newCertificate(t *testing.T, domain string) (certificateapi.PEM, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	issuer := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "E2E Issuer"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: template.NotBefore, NotAfter: template.NotAfter,
	}
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	root := *issuer
	root.SerialNumber = big.NewInt(1)
	root.Subject.CommonName = "E2E Root"
	intermediate, err := x509.CreateCertificate(rand.Reader, issuer, &root, &issuerKey.PublicKey, rootKey)
	require.NoError(t, err)
	issuer, err = x509.ParseCertificate(intermediate)
	require.NoError(t, err)
	leaf, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, issuerKey)
	require.NoError(t, err)
	return certificateapi.PEM{
		IntermediateCertificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediate}),
		ServerCertificate:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		PrivateKey:              pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}, leaf
}

// Temporary E2E-only inspection of the newly imported certificate.
type certificateFieldProbe struct {
	http.RoundTripper
	t      *testing.T
	prefix string
}

func (p *certificateFieldProbe) RoundTrip(req *http.Request) (*http.Response, error) {
	path, own := strings.CutPrefix(req.URL.EscapedPath(), p.prefix)
	if req.Method != http.MethodGet || !own {
		return p.RoundTripper.RoundTrip(req)
	}
	switch {
	case path == "versions":
		page := req.Clone(req.Context())
		q := page.URL.Query()
		q.Set("pageSize", "1")
		page.URL.RawQuery = q.Encode()
		return p.inspect(page, "ListVersions")
	case strings.HasSuffix(path, ":private_key"):
		// Fetch public details explicitly even when ListVersions contains the PEM.
		public := req.Clone(req.Context())
		public.URL.Path = strings.TrimSuffix(public.URL.Path, ":private_key")
		public.URL.RawPath = ""
		resp, err := p.inspect(public, "GetVersion")
		if err != nil {
			return nil, err
		}
		resp.Body.Close()
		return p.inspect(req, "GetPrivateKey")
	default:
		return p.inspect(req, "GetVersion")
	}
}

func (p *certificateFieldProbe) inspect(req *http.Request, method string) (*http.Response, error) {
	resp, err := p.RoundTripper.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return resp, nil
	}
	p.names(method, fields)
	if method == "ListVersions" {
		var items []map[string]json.RawMessage
		if json.Unmarshal(fields["versions"], &items) == nil {
			for _, item := range items {
				p.names("ListVersions.versions[]", item)
			}
		}
	}
	if method == "GetPrivateKey" {
		var v map[string]json.RawMessage
		if json.Unmarshal(fields["version"], &v) == nil {
			p.names("GetPrivateKey.version", v)
		}
	}
	return resp, nil
}

// Emit only literal field names from the known schema, never data supplied by the server.
func (p *certificateFieldProbe) names(method string, object map[string]json.RawMessage) {
	var keys []string
	for _, key := range []string{
		"versions", "nextPageToken", "next_page_token", "version", "privateKey", "private_key",
		"id", "certificateId", "certificate_id", "enabled", "status", "serverCertificate", "server_certificate",
		"intermediateCertificate", "intermediate_certificate", "expiresAt", "expires_at", "dnsNames", "dns_names",
		"commonName", "common_name", "issuer", "authorityKeyId", "authority_key_id", "createdAt", "created_at",
		"errorCode", "error_code", "privateKeyAlgorithm", "private_key_algorithm",
	} {
		if _, ok := object[key]; ok {
			keys = append(keys, key)
		}
	}
	p.t.Logf("CM_FIELDS %s %s", method, strings.Join(keys, ","))
}
