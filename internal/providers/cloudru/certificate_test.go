package cloudru

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v2 "github.com/cloudru-tech/secret-manager-sdk/api/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru/certificateapi"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"go.uber.org/mock/gomock"
)

func certificateFixture(t *testing.T, domains []string, cn string) certificateapi.Material {
	t.Helper()
	return certificateFixtureAt(t, domains, cn, time.Now().Add(-time.Hour))
}

func certificateFixtureAt(t *testing.T, domains []string, cn string, start time.Time) certificateapi.Material {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"},
		NotBefore: start, NotAfter: start.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, DNSNames: domains,
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return certificateapi.Material{
		PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		Version: certificateapi.Version{ID: "7", CertificateID: "cert-id", Enabled: true, Status: "VERSION_STATUS_READY",
			ExpiresAt:               ca.NotAfter.UTC().Format(time.RFC3339),
			ServerCertificate:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
			IntermediateCertificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))},
	}
}

func TestValidateCertificateName(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		valid bool
	}{
		{"X", true}, {"Web_1.prod-2", true}, {"_app", true}, {strings.Repeat("x", 58), true},
		{"", false}, {"web+", false}, {"a+b", false}, {"x;y", false}, {"a/b", false}, {" a", false},
		{"web-", false}, {"web.", false}, {"web_", false}, {"домен", false}, {strings.Repeat("x", 59), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.valid, validateCertificateName(tt.name) == nil)
		})
	}
}

func TestMapCertificate(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name         string
		domains      []string
		cn, label    string
		withoutChain bool
	}{
		{"SAN", []string{"www.domain.com", "DOMAIN.COM.", "domain.com"}, "ignored.example", "domain.com,www.domain.com", false},
		{"changed SAN", []string{"www.domain.com", "*.example.com"}, "ignored.example", "*.example.com,www.domain.com", false},
		{"CN fallback without intermediate", nil, "domain.com", "domain.com", true},
		{"no DNS SAN or CN", nil, "", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			material := certificateFixture(t, tt.domains, tt.cn)
			if tt.withoutChain {
				material.Version.IntermediateCertificate = ""
			}
			expires := material.Version.ExpiresAt
			material.Version.ExpiresAt = "2099-01-01T00:00:00Z"
			cert := certificateapi.Certificate{ID: "cert-id", Name: "Web_1", Description: "TLS"}
			secret, value, err := mapCertificate(cert, material, time.Now())
			require.NoError(t, err)
			labels := map[string]string{"type": "certificate", "certificate.expires_at": expires}
			if tt.label != "" {
				labels["certificate.domains"] = tt.label
			}
			assert.Equal(t, contracts.Secret{
				Path: "certs-web_1", FullPath: "certificate-manager/cert-id", VersionID: "cert-id-7", Description: "TLS",
				Labels: labels,
			}, secret)
			assert.Equal(t, material.Version.ServerCertificate+material.Version.IntermediateCertificate+material.PrivateKey, string(value))
			_, err = tls.X509KeyPair(value, value)
			require.NoError(t, err)
		})
	}
}

func TestMapCertificateFailures(t *testing.T) {
	const broken = "-----BEGIN CERTIFICATE-----\nbad!\n-----END CERTIFICATE-----\n"
	t.Parallel()
	for _, tt := range []struct {
		name   string
		change func(*certificateapi.Material)
		want   string
	}{
		{"leaf", func(m *certificateapi.Material) { m.Version.ServerCertificate = "invalid" }, "invalid certificate PEM"},
		{"missing leaf with chain", func(m *certificateapi.Material) {
			m.Version.ServerCertificate = ""
		}, "missing leaf certificate"},
		{"chain", func(m *certificateapi.Material) { m.Version.IntermediateCertificate = "invalid" }, "invalid certificate PEM"},
		{"bad intermediate before valid block", func(m *certificateapi.Material) {
			m.Version.IntermediateCertificate = broken + m.Version.IntermediateCertificate
		}, "invalid certificate PEM"},
		{"bad leaf before valid block", func(m *certificateapi.Material) {
			m.Version.ServerCertificate = broken + m.Version.ServerCertificate
		}, "invalid certificate PEM"},
		{"broken key before valid key", func(m *certificateapi.Material) {
			m.PrivateKey = "-----BEGIN PRIVATE KEY-----\nbad!\n-----END PRIVATE KEY-----\n" + m.PrivateKey
		}, "private key"},
		{"key", func(m *certificateapi.Material) { m.PrivateKey = "invalid" }, "private key pair"},
		{"extra key", func(m *certificateapi.Material) { m.PrivateKey += m.PrivateKey }, "private key pair"},
		{"mismatched key", func(m *certificateapi.Material) {
			m.PrivateKey = certificateFixture(t, []string{"domain.com"}, "").PrivateKey
		}, "private key pair"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			material := certificateFixture(t, []string{"domain.com"}, "")
			tt.change(&material)
			secrets, values, err := mapCertificate(certificateapi.Certificate{ID: "cert-id"}, material, time.Now())
			require.ErrorContains(t, err, tt.want)
			assert.Empty(t, secrets)
			assert.Nil(t, values)
		})
	}
}

func TestActiveCertificateVersions(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name     string
		versions []certificateapi.Version
		want     []uint64
		wantErr  bool
	}{
		{"latest usable", []certificateapi.Version{
			{ID: "5", Enabled: true, Status: "VERSION_STATUS_READY", ExpiresAt: "2030-01-01T00:00:00Z"},
			{ID: "7", Enabled: true, Status: "VERSION_STATUS_WARNING", ExpiresAt: "2030-01-01T00:00:00Z"},
			{ID: "8", Enabled: false, Status: "VERSION_STATUS_READY"},
			{ID: "9", Enabled: true, Status: "VERSION_STATUS_PROCESSING"},
			{ID: "10", Enabled: true, Status: "VERSION_STATUS_READY", ExpiresAt: "2020-01-01T00:00:00Z"},
		}, []uint64{7, 5}, false},
		{"none", nil, nil, false},
		{"invalid ID", []certificateapi.Version{{ID: "0", Enabled: true, Status: "VERSION_STATUS_READY", ExpiresAt: "2030-01-01T00:00:00Z"}}, nil, true},
		{"invalid expiry", []certificateapi.Version{{ID: "1", Enabled: true, Status: "VERSION_STATUS_READY", ExpiresAt: "bad"}}, nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := activeCertificateVersions(tt.versions, time.Date(2026, 10, 3, 0, 0, 0, 0, time.UTC))
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantErr, err != nil)
		})
	}
}

func TestProviderCertificateSource(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                                        string
		enabled, broken, collision, versionMismatch bool
	}{
		{name: "disabled"}, {name: "enabled", enabled: true}, {name: "invalid key", enabled: true, broken: true},
		{name: "name collision", enabled: true, collision: true}, {name: "wrong version", enabled: true, versionMismatch: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			material := certificateFixture(t, []string{"domain.com"}, "")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.True(t, tt.enabled, "disabled source must not make HTTP requests")
				assert.Equal(t, "Bearer token", r.Header.Get("Authorization"))
				var response any
				switch {
				case r.URL.Path == "/v1/certificate":
					assert.Equal(t, "project-id", r.URL.Query().Get("projectId"))
					response = map[string]any{"certificates": []certificateapi.Certificate{
						{ID: "skip-me", Name: "invalid+name"}, {ID: "cert-id", Name: "Web_1"},
					}}
				case r.URL.Path == "/v1/certificate/cert-id/versions":
					response = map[string]any{"versions": []certificateapi.Version{material.Version}}
				default:
					assert.Equal(t, "/v1/certificate/cert-id/version/7:private_key", r.URL.Path)
					copyMaterial := material
					if tt.broken {
						copyMaterial.PrivateKey = "broken"
					}
					if tt.versionMismatch {
						copyMaterial.Version.ID = "8"
					}
					response = copyMaterial
				}
				assert.NoError(t, json.NewEncoder(w).Encode(response))
			}))
			defer server.Close()
			client, err := certificateapi.NewClient(server.URL, server.Client(), func(context.Context) (string, error) { return "token", nil })
			require.NoError(t, err)
			secretClient := NewMocksecretServiceClient(gomock.NewController(t))
			ordinary := &v2.Secret{Path: "password", Versions: []*v2.SecretVersion{{Id: 1, State: v2.VersionState_ENABLED}}}
			if tt.collision {
				ordinary.Path = "certs-web_1"
			}
			secretClient.EXPECT().Search(gomock.Any(), &v2.SearchSecretRequest{ProjectId: "project-id", Depth: -1}).Return(
				&v2.SearchSecretResponse{Secrets: []*v2.Secret{ordinary}}, nil)
			p := &Provider{cfg: Config{ProjectID: "project-id"}, secretService: secretClient, certificateManager: client}
			p.cfg.CertificateManager.Enabled = tt.enabled
			secrets, err := p.ListSecrets(t.Context())
			if tt.broken || tt.collision || tt.versionMismatch {
				require.Error(t, err)
				assert.Nil(t, secrets)
				assert.Empty(t, p.certificatePayloads)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, map[string]string{"type": "secret"}, secrets[ordinary.Path].Labels)
			if !tt.enabled {
				assert.Len(t, secrets, 1)
				return
			}
			assert.Len(t, secrets, 2)
			assert.Equal(t, "cert-id-7", secrets["certs-web_1"].VersionID)
			want := []byte(material.Version.ServerCertificate + material.Version.IntermediateCertificate + material.PrivateKey)
			bundle, err := p.GetSecretPayload(t.Context(), "certs-web_1")
			require.NoError(t, err)
			assert.Equal(t, want, bundle)
			bundle[0] = 'x'
			again, err := p.GetSecretPayload(t.Context(), "certs-web_1")
			require.NoError(t, err)
			assert.Equal(t, want, again)
		})
	}
}

func TestProviderCertificateCollisionAndAtomicCache(t *testing.T) {
	t.Parallel()
	material := certificateFixture(t, []string{"domain.com"}, "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var response any
		switch {
		case r.URL.Path == "/v1/certificate":
			response = map[string]any{"certificates": []certificateapi.Certificate{{ID: "cert-id", Name: "web"}, {ID: "another", Name: "WEB"}}}
		case strings.HasSuffix(r.URL.Path, "/versions"):
			response = map[string]any{"versions": []certificateapi.Version{material.Version}}
		default:
			copyMaterial := material
			copyMaterial.Version.CertificateID = ""
			response = copyMaterial
		}
		assert.NoError(t, json.NewEncoder(w).Encode(response))
	}))
	defer server.Close()
	client, err := certificateapi.NewClient(server.URL, server.Client(), func(context.Context) (string, error) { return "token", nil })
	require.NoError(t, err)
	old := map[string][]byte{"previous": []byte("old bundle")}
	p := &Provider{certificateManager: client, certificatePayloads: old}
	err = p.addCertificates(t.Context(), map[string]contracts.Secret{})
	require.ErrorContains(t, err, "collision")
	assert.Equal(t, old, p.certificatePayloads)
}

func TestLoadCertificateVersionFallback(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		broken bool
	}{{"future leaf", false}, {"broken key is fatal", true}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			current := certificateFixture(t, []string{"current.test"}, "")
			future := certificateFixtureAt(t, []string{"future.test"}, "", time.Now().Add(time.Hour))
			future.Version.ID = "10"
			if tt.broken {
				future.PrivateKey = "invalid"
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var response any
				switch r.URL.Path {
				case "/v1/certificate/cert-id/versions":
					response = map[string]any{"versions": []certificateapi.Version{current.Version, future.Version}}
				case "/v1/certificate/cert-id/version/10:private_key":
					response = future
				case "/v1/certificate/cert-id/version/7:private_key":
					assert.False(t, tt.broken)
					response = current
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
				assert.NoError(t, json.NewEncoder(w).Encode(response))
			}))
			defer server.Close()
			client, err := certificateapi.NewClient(server.URL, server.Client(), func(context.Context) (string, error) { return "token", nil })
			require.NoError(t, err)
			provider := Provider{certificateManager: client}
			got, bundle, err := provider.loadCertificate(t.Context(), certificateapi.Certificate{ID: "cert-id", Name: "web"})
			if tt.broken {
				require.ErrorContains(t, err, "private key pair")
				assert.Nil(t, bundle)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "cert-id-7", got.VersionID)
			assert.Equal(t, "current.test", got.Labels["certificate.domains"])
			assert.Equal(t, current.Version.ServerCertificate+current.Version.IntermediateCertificate+current.PrivateKey, string(bundle))
		})
	}
}
