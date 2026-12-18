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
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caarlos0/env/v11"
	iam "github.com/cloudru-tech/iam-sdk/api/auth/v1"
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
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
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
	require.NoError(t, cfg.ResolveEndpoints(ctx))
	provider, err := cloudru.NewProvider(ctx, cfg)
	require.NoError(t, err)
	api := newCertificateAdmin(t, ctx, cfg)

	name := "cs-e2e-" + uuid.NewString()[:12]
	domain := name + ".example.com"
	body, leaf := newCertificate(t, domain)
	body["name"], body["projectId"] = name, cfg.ProjectID
	var cert certificateapi.Certificate
	require.NoError(t, api.request(ctx, http.MethodPost, "", body, &cert))
	require.NotEmpty(t, cert.ID)
	path := "/" + url.PathEscape(cert.ID)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		require.NoError(t, api.request(cleanup, http.MethodDelete, path, nil, nil), "delete test certificate %s", cert.ID)
	})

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
		body, nextLeaf := newCertificate(t, domain)
		body["enabled"] = true
		var version certificateapi.Version
		require.NoError(t, api.request(ctx, http.MethodPost, path+"/version", body, &version))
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
	if !ok || secret.FullPath != s.fullPath || secret.Labels["type"] != "certificate" {
		return nil, fmt.Errorf("test certificate %q not available", s.name)
	}
	return map[string]contracts.Secret{s.name: secret}, nil
}

func (s *testCertificateSource) waitVersion(t *testing.T, ctx context.Context, version string) contracts.Secret {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		secrets, err := s.ListSecrets(ctx)
		secret := secrets[s.name]
		if err == nil && (version == "" || secret.VersionID == version) {
			return secret
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %s version %q, got %q, last error %v", s.name, version, secret.VersionID, err)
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

func newCertificate(t *testing.T, domain string) (map[string]any, []byte) {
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
	leaf, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	// encoding/json encodes []byte as Base64 as required by the import and version APIs.
	return map[string]any{
		"serverCertificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		"privateKey":        pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}, leaf
}

// Write access is confined to the E2E fixture. The production client only reads certificates.
type certificateAdmin struct {
	endpoint, token string
}

func newCertificateAdmin(t *testing.T, ctx context.Context, cfg cloudru.Config) certificateAdmin {
	t.Helper()
	conn, err := grpc.NewClient(cfg.IAM.Address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13})))
	require.NoError(t, err)
	defer conn.Close()
	token, err := iam.NewAuthServiceClient(conn).GetToken(ctx, &iam.GetTokenRequest{KeyId: cfg.IAM.ClientID, Secret: cfg.IAM.ClientSecret})
	require.NoError(t, err)
	endpoint := strings.TrimRight(cfg.CertificateManager.Address, "/")
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	return certificateAdmin{endpoint: endpoint + "/v1/certificate", token: token.GetAccessToken()}
}

func (a certificateAdmin) request(ctx context.Context, method, path string, body map[string]any, out any) error {
	var data bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&data).Encode(body); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, a.endpoint+path, &data)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}
