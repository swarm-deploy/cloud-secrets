package engine

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/moby/moby/api/types/swarm"
	dock "github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
)

func TestDockerSecretLabels(t *testing.T) {
	t.Parallel()
	for _, version := range []bool{false, true} {
		t.Run(map[bool]string{false: "parent", true: "version"}[version], func(t *testing.T) {
			t.Parallel()
			providerLabels := map[string]string{
				"type": "certificate", "certificate.domains": "domain.com",
				"expires_at":                   "2030-01-02T03:04:05Z",
				"cloud-secrets.secret.managed": "false", "logical_path": "override", "external_path": "override",
				"external_version_id": "override", "description": "override", "cloud-secrets.future": "override",
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodPost, r.Method)
				var spec swarm.SecretSpec
				require.NoError(t, json.NewDecoder(r.Body).Decode(&spec))
				expectedName := "certs-Web_1"
				if version {
					expectedName += "-version-2"
				}
				assert.Equal(t, expectedName, spec.Name)
				assert.Equal(t, []byte("PEM bundle"), spec.Data)
				assert.Equal(t, map[string]string{
					"type": "certificate", "certificate.domains": "domain.com",
					"expires_at": "2030-01-02T03:04:05Z", "cloud-secrets.secret.managed": "true",
					"logical_path": "certs-Web_1", "external_path": "external-path",
					"external_version_id": "version-2", "description": "TLS",
				}, spec.Labels)
				w.WriteHeader(http.StatusCreated)
				_, err := w.Write([]byte(`{"ID":"created-id"}`))
				assert.NoError(t, err)
			}))
			defer server.Close()
			client, err := dock.New(dock.WithHost(server.URL), dock.WithHTTPClient(server.Client()), dock.WithAPIVersion("1.55"))
			require.NoError(t, err)
			defer func() { assert.NoError(t, client.Close()) }()
			engine := NewDockerClient(client, metrics.NopDocker{})
			if version {
				got, createErr := engine.CreateSecretVersion(t.Context(), ExistingSecret{Path: "certs-Web_1", ExternalPath: "external-path"},
					CreatingSecretVersion{Path: "certs-Web_1-version-2", Description: "TLS", ExternalID: "version-2", Value: []byte("PEM bundle"), Labels: providerLabels})
				require.NoError(t, createErr)
				assert.Equal(t, "created-id", got.ID)
			} else {
				require.NoError(t, engine.CreateSecret(t.Context(), CreatingSecret{Path: "certs-Web_1", Description: "TLS",
					ExternalPath: "external-path", ExternalVersionID: "version-2", Value: []byte("PEM bundle"), Labels: providerLabels}))
			}
			assert.Equal(t, "false", providerLabels["cloud-secrets.secret.managed"], "input metadata must remain unchanged")
		})
	}
}

func TestMapSecretsInterruptedRotation(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := w.Write([]byte(`[
            {"ID":"unmanaged","Spec":{"Name":"Unmanaged"}},
            {"ID":"orphan","Spec":{"Name":"orphan-version","Labels":{"logical_path":"lost-parent"}}},
            {"ID":"temporary","UpdatedAt":"2026-01-02T00:00:00Z","Spec":{"Name":"generated-name",
                "Labels":{"type":"certificate","logical_path":"certs-web","external_path":"certificate-manager/id",
                "external_version_id":"id-2","cloud-secrets.secret.managed":"true"}}},
            {"ID":"parent","UpdatedAt":"2026-01-01T00:00:00Z","Spec":{"Name":"certs-web",
                "Labels":{"type":"certificate","logical_path":"certs-web","external_path":"certificate-manager/id",
                "external_version_id":"id-1","cloud-secrets.secret.managed":"true"}}}
        ]`))
		assert.NoError(t, err)
	}))
	defer server.Close()
	client, err := dock.New(dock.WithHost(server.URL), dock.WithHTTPClient(server.Client()), dock.WithAPIVersion("1.55"))
	require.NoError(t, err)
	defer func() { assert.NoError(t, client.Close()) }()
	secrets, names, err := NewDockerClient(client, metrics.NopDocker{}).SecretInventory(t.Context())
	require.NoError(t, err)
	assert.Len(t, secrets, 1)
	assert.ElementsMatch(t, []string{"unmanaged", "orphan-version", "generated-name", "certs-web"}, slices.Collect(maps.Keys(names)))
	secret := secrets["certs-web"]
	require.NotNil(t, secret)
	require.Len(t, secret.Versions, 2)
	assert.Equal(t, "parent", secret.ID)
	latest := secret.LatestVersion()
	assert.Equal(t, "temporary", latest.ID)
	assert.Equal(t, "certificate", latest.Type)
	assert.Equal(t, "generated-name", latest.Name)
	assert.True(t, latest.Managed)
	assert.Equal(t, "certificate-manager/id", latest.ExternalPath)
	assert.Equal(t, "id-2", latest.ExternalID)
}
