package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/caarlos0/env/v11"
	"github.com/google/uuid"
	"github.com/moby/moby/api/types/swarm"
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

func cloudRUProvider(t *testing.T, ctx context.Context, certificates bool) *cloudru.Provider {
	t.Helper()
	for _, key := range []string{"CLOUDRU_PROJECT_ID", "CLOUDRU_IAM_CLIENT_ID", "CLOUDRU_IAM_CLIENT_SECRET"} {
		if os.Getenv(key) == "" {
			t.Skipf("set %s to run Cloud.ru E2E", key)
		}
	}
	var cfg cloudru.Config
	require.NoError(t, env.ParseWithOptions(&cfg, env.Options{Prefix: "CLOUDRU_"}))
	cfg.CertificateManager.Enabled = certificates
	if !certificates && cfg.RootFolder != "" {
		cfg.RootFolderOmitPrefix = true
	}
	provider, err := cloudru.NewProvider(ctx, cfg)
	require.NoError(t, err)
	return provider
}

func TestCloudRUSecretManager(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	provider := cloudRUProvider(t, ctx, false)
	name := "cs-e2e-" + uuid.NewString()[:12]
	value := []byte(uuid.NewString())
	created, err := provider.CreateSecret(ctx, contracts.CreateSecretRequest{
		Path: name, Value: value, Description: "cloud-secrets E2E",
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		// The disposable secret still has active versions.
		require.NoError(t, provider.DeleteSecret(cleanup, name, true), "delete test secret %s", name)
		t.Logf("Deleted test secret %s", name)
	})
	t.Logf("Created test secret %s", name)

	source := &cloudRUSource{Provider: provider, name: name, fullPath: created.FullPath, kind: "secret", expected: value}
	first := source.waitVersion(t, ctx, "")
	require.NotEmpty(t, first.VersionID)
	require.Equal(t, "cloud-secrets E2E", first.Description)
	swarm := source.checkInitialSync(t, ctx, first)

	t.Run("rotate", func(t *testing.T) {
		nextValue := []byte(uuid.NewString())
		version, err := provider.CreateSecretVersion(ctx, name, nextValue)
		require.NoError(t, err)
		require.NotEqual(t, first.VersionID, version)
		next := source.waitVersion(t, ctx, version)
		source.expected = nextValue
		source.checkRotation(t, ctx, swarm, next)
	})
}

func TestCloudRUCertificates(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	provider := cloudRUProvider(t, ctx, true)
	name := "cs-e2e-" + uuid.NewString()[:12]
	domain := name + ".example.com"
	data, leaf := newCertificate(t, domain)
	cert, err := provider.CreateCertificate(ctx, name, data)
	require.NoError(t, err)
	require.NotEmpty(t, cert.ID)
	activeID := cert.ID
	t.Cleanup(func() {
		if activeID == "" {
			return
		}
		cleanup, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		require.NoError(t, provider.DeleteCertificate(cleanup, activeID), "delete test certificate %s", activeID)
		t.Logf("Deleted test certificate %s", name)
	})
	t.Logf("Imported test certificate %s", name)

	source := &cloudRUSource{
		Provider: provider, name: "certs-" + name, fullPath: "certificate-manager/" + cert.ID, kind: "certificate", expected: leaf,
	}
	first := source.waitVersion(t, ctx, "")
	require.Equal(t, domain, first.Labels["certificate.domains"])
	require.NotEmpty(t, first.Labels["expires_at"])
	swarm := source.checkInitialSync(t, ctx, first)

	t.Run("rotate", func(t *testing.T) {
		nextData, nextLeaf := newCertificate(t, domain)
		version, createErr := provider.CreateCertificateVersion(ctx, cert.ID, nextData)
		require.NoError(t, createErr)
		require.NotEmpty(t, version.ID.String())
		next := source.waitVersion(t, ctx, cert.ID+"-"+version.ID.String())
		require.NotEqual(t, first.VersionID, next.VersionID)
		source.expected = nextLeaf
		source.checkRotation(t, ctx, swarm, next)
	})

	t.Run("recreate with the same name", func(t *testing.T) {
		nextData, nextLeaf := newCertificate(t, domain)
		// Keep the existing Swarm secret until the replacement is visible in Cloud.ru.
		require.NoError(t, provider.DeleteCertificate(ctx, cert.ID))
		activeID = ""
		replacement, err := provider.CreateCertificate(ctx, name, nextData)
		require.NoError(t, err)
		activeID = replacement.ID
		require.NotEmpty(t, replacement.ID)
		require.NotEqual(t, cert.ID, replacement.ID)

		source.fullPath = "certificate-manager/" + replacement.ID
		if swarm != nil {
			source.registerSecretCleanup(t)
		}
		next := source.waitVersion(t, ctx, "")
		require.NotEqual(t, first.VersionID, next.VersionID)
		source.expected = nextLeaf
		source.checkRotation(t, ctx, swarm, next)
	})
}

// Only sync the object created by this test, even in a shared project.
type cloudRUSource struct {
	contracts.Provider
	name, fullPath, kind string
	expected             []byte
	reads                int
	docker               dock.APIClient
	digest               [sha256.Size]byte
}

func (s *cloudRUSource) ListSecrets(ctx context.Context) (map[string]contracts.Secret, error) {
	secrets, err := s.Provider.ListSecrets(ctx)
	if err != nil {
		return nil, err
	}
	key := s.name
	if s.kind == "secret" {
		key = s.fullPath
	}
	secret, ok := secrets[key]
	if !ok {
		return map[string]contracts.Secret{}, nil
	}
	if secret.Path != s.name || secret.FullPath != s.fullPath || secret.Labels["type"] != s.kind {
		return nil, fmt.Errorf("unexpected source for test %s %q", s.kind, s.name)
	}
	load := secret.GetPayload
	secret.GetPayload = func(ctx context.Context) ([]byte, error) {
		return s.checkPayload(ctx, secret.VersionID, load)
	}
	return map[string]contracts.Secret{s.name: secret}, nil
}

func (s *cloudRUSource) waitVersion(t *testing.T, ctx context.Context, version string) contracts.Secret {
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

func (s *cloudRUSource) checkPayload(ctx context.Context, version string, load func(context.Context) ([]byte, error)) ([]byte, error) {
	s.reads++
	payload, err := load(ctx)
	if err != nil {
		return nil, err
	}
	got := payload
	if s.kind == "certificate" {
		pair, err := tls.X509KeyPair(payload, payload)
		if err != nil {
			return nil, err
		}
		got = pair.Certificate[0]
	}
	if !bytes.Equal(s.expected, got) {
		return nil, fmt.Errorf("unexpected %s payload for version %s", s.kind, version)
	}
	s.digest = sha256.Sum256(payload)
	return payload, nil
}

func (s *cloudRUSource) checkInitialSync(t *testing.T, ctx context.Context, first contracts.Secret) *sync.Synchronizer {
	t.Helper()
	if os.Getenv("CS_E2E") != "1" {
		_, err := first.GetPayload(ctx)
		require.NoError(t, err)
		return nil
	}
	swarm := cloudRUSwarm(t, ctx, s)
	result, err := swarm.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, result.Created)
	require.Equal(t, 1, s.reads)
	result, err = swarm.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, result.Skipped)
	require.Equal(t, 1, s.reads)
	return swarm
}

func (s *cloudRUSource) checkRotation(t *testing.T, ctx context.Context, swarm *sync.Synchronizer, next contracts.Secret) {
	t.Helper()
	reads := s.reads
	if swarm == nil {
		_, err := next.GetPayload(ctx)
		require.NoError(t, err)
	} else {
		result, err := swarm.Sync(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, result.Updated)
		result, err = swarm.Sync(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, result.RemovedSecretVersions)
		s.checkRestoredSecret(t, ctx, next)
	}
	require.Equal(t, reads+1, s.reads)
}

func (s *cloudRUSource) checkRestoredSecret(t *testing.T, ctx context.Context, next contracts.Secret) {
	t.Helper()
	secret, err := dockertester.NewSecretTester(s.docker).GetSecret(ctx, s.name)
	require.NoError(t, err)
	require.Equal(t, next.FullPath, secret.Spec.Labels["external_path"])
	require.Equal(t, next.VersionID, secret.Spec.Labels["external_version_id"])
	require.Subset(t, secret.Spec.Labels, next.Labels)

	// Verify the mounted bytes inside Swarm without printing the secret to service logs.
	services := dockertester.NewServiceTester(s.docker)
	id, err := services.Deploy(ctx, swarm.ServiceSpec{
		Annotations: swarm.Annotations{Name: s.name + "-check"},
		Mode:        oneReplica(),
		TaskTemplate: swarm.TaskSpec{
			ContainerSpec: &swarm.ContainerSpec{
				Image:   "alpine:3.20",
				Command: []string{"sh", "-ec", fmt.Sprintf("echo '%x  /run/secrets/value' | sha256sum -c -", s.digest)},
				Secrets: []*swarm.SecretReference{dockertester.SecretRef("value", s.name, secret.ID)},
			},
			RestartPolicy: &swarm.RestartPolicy{Condition: swarm.RestartPolicyConditionNone},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, services.DeleteAndWait(cleanup, id))
	})
	require.NoError(t, services.WaitHealthy(ctx, id))
}

func cloudRUSwarm(t *testing.T, ctx context.Context, source *cloudRUSource) *sync.Synchronizer {
	t.Helper()
	client, err := dock.New(dock.FromEnv, dock.WithAPIVersionFromEnv())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	source.docker = client
	dockertester.NewSecretTester(client).RequireNotExists(ctx, t, source.name)
	source.registerSecretCleanup(t)
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "cloudru_e2e"})
	return sync.NewSynchronizer(engine.NewDockerClient(client, group.Docker), source, group.Secrets, false, secretname.FolderDelimiterDash)
}

func (s *cloudRUSource) registerSecretCleanup(t *testing.T) {
	t.Helper()
	fullPath := s.fullPath
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		require.NoError(t, dockertester.NewSecretTester(s.docker).DeleteByLabels(cleanup, map[string]string{
			"external_path": fullPath, "logical_path": s.name, "cloud-secrets.secret.managed": "true",
		}))
	})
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
	leaf, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return certificateapi.PEM{
		ServerCertificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		PrivateKey:        pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}, leaf
}
