package cloudru

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v2 "github.com/cloudru-tech/secret-manager-sdk/api/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru/certificateapi"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/types/known/wrapperspb"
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
			leaf, _, err := parseCertificateChain(material.Version)
			require.NoError(t, err)
			secret := mapCertificate(cert, material.Version, leaf)
			value, err := certificateBundle(material, time.Now())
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

func TestCertificateBundleFailures(t *testing.T) {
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
			values, err := certificateBundle(material, time.Now())
			require.ErrorContains(t, err, tt.want)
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
			var ids []uint64
			for _, candidate := range got {
				ids = append(ids, candidate.id)
			}
			assert.Equal(t, tt.want, ids)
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
			var keyRequests atomic.Int32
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
					keyRequests.Add(1)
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
			ordinary := &v2.Secret{Path: "certs-password", Versions: []*v2.SecretVersion{{Id: 1, State: v2.VersionState_ENABLED}}}
			if tt.collision {
				ordinary.Path = "certs-web_1"
			}
			secretClient.EXPECT().Search(gomock.Any(), &v2.SearchSecretRequest{ProjectId: "project-id", Depth: -1}).Return(
				&v2.SearchSecretResponse{Secrets: []*v2.Secret{ordinary}}, nil)
			p := &Provider{secrets: &secretProvider{cfg: Config{ProjectID: "project-id"}, secretService: secretClient}}
			if tt.enabled {
				p.certificates = &certificateProvider{client: client, projectID: "project-id"}
			}
			secrets, err := p.ListSecrets(t.Context())
			assert.Zero(t, keyRequests.Load())
			if tt.collision {
				require.ErrorContains(t, err, "collision")
				assert.Nil(t, secrets)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, map[string]string{"type": "secret"}, secrets[ordinary.Path].Labels)
			secretClient.EXPECT().Access(gomock.Any(), &v2.AccessSecretRequest{ProjectId: "project-id", Path: ordinary.Path}).
				Return(&v2.AccessSecretResponse{Payload: wrapperspb.Bytes([]byte("ordinary"))}, nil)
			ordinaryValue, err := p.GetSecretPayload(t.Context(), secrets[ordinary.Path])
			require.NoError(t, err)
			assert.Equal(t, "ordinary", string(ordinaryValue))
			assert.Zero(t, keyRequests.Load())
			if !tt.enabled {
				assert.Len(t, secrets, 1)
				return
			}
			assert.Len(t, secrets, 2)
			secret := secrets["certs-web_1"]
			require.Equal(t, "cert-id-7", secret.VersionID)
			bundle, err := p.GetSecretPayload(t.Context(), secret)
			assert.EqualValues(t, 1, keyRequests.Load())
			if tt.broken || tt.versionMismatch {
				require.Error(t, err)
				assert.Nil(t, bundle)
				return
			}
			require.NoError(t, err)
			want := []byte(material.Version.ServerCertificate + material.Version.IntermediateCertificate + material.PrivateKey)
			assert.Equal(t, want, bundle)
		})
	}
}

func TestProviderCertificateCollision(t *testing.T) {
	t.Parallel()
	material := certificateFixture(t, []string{"domain.com"}, "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var response any
		switch {
		case r.URL.Path == "/v1/certificate":
			response = map[string]any{"certificates": []certificateapi.Certificate{{ID: "cert-id", Name: "web"}, {ID: "another", Name: "WEB"}}}
		case strings.HasSuffix(r.URL.Path, "/versions"):
			version := material.Version
			version.CertificateID = ""
			response = map[string]any{"versions": []certificateapi.Version{version}}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		assert.NoError(t, json.NewEncoder(w).Encode(response))
	}))
	defer server.Close()
	client, err := certificateapi.NewClient(server.URL, server.Client(), func(context.Context) (string, error) { return "token", nil })
	require.NoError(t, err)
	sm := NewMocksecretServiceClient(gomock.NewController(t))
	sm.EXPECT().Search(gomock.Any(), gomock.Any()).Return(&v2.SearchSecretResponse{}, nil)
	p := Provider{secrets: &secretProvider{secretService: sm}, certificates: &certificateProvider{client: client}}
	_, err = p.ListSecrets(t.Context())
	require.ErrorContains(t, err, "collision")
}

func TestLoadCertificateVersionFallback(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		omitPEM bool
	}{{"public PEM in list", false}, {"public PEM only in version details", true}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			current := certificateFixture(t, []string{"current.test"}, "")
			future := certificateFixtureAt(t, []string{"future.test"}, "", time.Now().Add(time.Hour))
			future.Version.ID = "10"
			expired := certificateFixtureAt(t, []string{"expired.test"}, "", time.Now().Add(-72*time.Hour))
			expired.Version.ID = "9"
			expired.Version.ExpiresAt = ""
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var response any
				switch r.URL.Path {
				case "/v1/certificate/cert-id/versions":
					version := current.Version
					version.ExpiresAt = ""
					if tt.omitPEM {
						version.ServerCertificate = ""
					}
					response = map[string]any{"versions": []certificateapi.Version{version, future.Version, expired.Version}}
				case "/v1/certificate/cert-id/version/7":
					assert.True(t, tt.omitPEM)
					response = current.Version
				default:
					t.Errorf("unexpected request %s", r.URL.Path)
				}
				assert.NoError(t, json.NewEncoder(w).Encode(response))
			}))
			defer server.Close()
			client, err := certificateapi.NewClient(server.URL, server.Client(), func(context.Context) (string, error) { return "token", nil })
			require.NoError(t, err)
			provider := certificateProvider{client: client}
			got, err := provider.loadCertificate(t.Context(), certificateapi.Certificate{ID: "cert-id", Name: "web"})
			require.NoError(t, err)
			assert.Equal(t, "cert-id-7", got.VersionID)
			assert.Equal(t, "current.test", got.Labels["certificate.domains"])
			assert.Equal(t, current.Version.ExpiresAt, got.Labels["certificate.expires_at"])
		})
	}
}

func TestCertificateBundleBase64(t *testing.T) {
	t.Parallel()
	m := certificateFixture(t, []string{"web.test"}, "")
	want := m.Version.ServerCertificate + m.Version.IntermediateCertificate + m.PrivateKey
	for _, field := range []*string{&m.Version.ServerCertificate, &m.Version.IntermediateCertificate, &m.PrivateKey} {
		*field = base64.StdEncoding.EncodeToString([]byte(*field))
	}
	got, err := certificateBundle(m, time.Now())
	require.NoError(t, err)
	assert.Equal(t, want, string(got))
}

func TestCertificatePayloadRequiresExplicitVersion(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"", "cert-id-0", "cert-id-latest", "another-7"} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			p := certificateProvider{}
			_, err := p.GetSecretPayload(t.Context(), contracts.Secret{FullPath: "certificate-manager/cert-id", VersionID: id})
			require.ErrorContains(t, err, "invalid certificate version ID")
		})
	}
}
