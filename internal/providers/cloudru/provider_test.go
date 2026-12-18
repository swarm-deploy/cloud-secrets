package cloudru

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru/certificateapi"
)

func TestProvider_Definition(t *testing.T) {
	t.Parallel()

	provider := &Provider{secrets: &secretProvider{cfg: Config{ProjectID: "project-id"}}}

	definition := provider.Definition()

	assert.Equal(t, "Cloud.ru Secret Manager", definition.Name)
	assert.Equal(t, "https://cloud.ru/docs/scsm/ug/index", definition.Links.Doc)
	assert.Equal(
		t,
		"https://console.cloud.ru/spa/secret-manager/list?projectId=project-id",
		definition.Links.Manager,
	)
}

func TestProviderResolveCertificateEndpoint(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                       string
		enabled                    bool
		discovered, override, want string
	}{
		{name: "disabled"},
		{name: "discovery", enabled: true, discovered: "https://cm.example", want: "https://cm.example"},
		{name: "public fallback", enabled: true, want: certificateapi.DefaultAddress},
		{name: "explicit override", enabled: true, discovered: "https://cm.example", override: "https://custom.example", want: "https://custom.example"},
		{name: "explicit public endpoint", enabled: true, discovered: "https://cm.example", override: certificateapi.DefaultAddress, want: certificateapi.DefaultAddress},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				endpoints := EndpointsResponse{Endpoints: []Endpoint{{ID: "iam", Address: "iam.example:443"}, {ID: "secret-manager", Address: "sm.example:443"}}}
				if tt.discovered != "" {
					endpoints.Endpoints = append(endpoints.Endpoints, Endpoint{ID: "certificate-manager", Address: tt.discovered})
				}
				assert.NoError(t, json.NewEncoder(w).Encode(endpoints))
			}))
			defer server.Close()
			cfg := Config{DiscoveryURL: server.URL}
			cfg.CertificateManager.Enabled = tt.enabled
			cfg.CertificateManager.Address = tt.override
			require.NoError(t, cfg.resolveEndpoints(t.Context()))
			assert.Equal(t, tt.want, cfg.CertificateManager.Address)
		})
	}
}

func TestProviderCertificateWrites(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, method, path, body, response string
		status                             int
	}{
		{
			name: "import", method: http.MethodPost, path: "/v1/certificate", status: http.StatusOK,
			body:     `{"projectId":"project","name":"web","serverCertificate":"bGVhZg==","intermediateCertificate":"Y2hhaW4=","privateKey":"a2V5"}`,
			response: `{"id":"cert-id","name":"web"}`,
		},
		{
			name: "version", method: http.MethodPost, path: "/v1/certificate/cert-id/version", status: http.StatusCreated,
			body:     `{"enabled":true,"serverCertificate":"bGVhZg==","privateKey":"a2V5"}`,
			response: `{"id":"2","certificate_id":"cert-id","enabled":true}`,
		},
		{name: "delete", method: http.MethodDelete, path: "/v1/certificate/cert-id", status: http.StatusNoContent},
		{
			name: "forbidden", method: http.MethodPost, path: "/v1/certificate", status: http.StatusForbidden,
			body:     `{"projectId":"project","name":"web","serverCertificate":"bGVhZg==","privateKey":"a2V5"}`,
			response: "sensitive response",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, tt.method, r.Method)
				assert.Equal(t, tt.path, r.RequestURI)
				assert.Equal(t, "Bearer shared-token", r.Header.Get("Authorization"))
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				if tt.body != "" {
					assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
					assert.JSONEq(t, tt.body, string(body))
				} else {
					assert.Empty(t, body)
				}
				w.WriteHeader(tt.status)
				if tt.response != "" {
					_, err = w.Write([]byte(tt.response))
					assert.NoError(t, err)
				}
			}))
			defer server.Close()
			client, err := certificateapi.NewClient(server.URL, server.Client(), func(context.Context) (string, error) { return "shared-token", nil })
			require.NoError(t, err)
			provider := Provider{certificates: &certificateProvider{client: client, projectID: "project"}}
			data := certificateapi.PEM{ServerCertificate: []byte("leaf"), PrivateKey: []byte("key")}
			switch tt.name {
			case "import":
				data.IntermediateCertificate = []byte("chain")
				cert, err := provider.CreateCertificate(t.Context(), "web", data)
				require.NoError(t, err)
				assert.Equal(t, "cert-id", cert.ID)
			case "version":
				version, err := provider.CreateCertificateVersion(t.Context(), "cert-id", data)
				require.NoError(t, err)
				assert.Equal(t, "2", version.ID.String())
				assert.Equal(t, "cert-id", version.CertificateID)
			case "delete":
				require.NoError(t, provider.DeleteCertificate(t.Context(), "cert-id"))
			case "forbidden":
				_, err := provider.CreateCertificate(t.Context(), "web", data)
				require.ErrorContains(t, err, "HTTP 403")
				assert.NotContains(t, err.Error(), tt.response)
			}
		})
	}
}

func TestProviderCertificateWritesDisabled(t *testing.T) {
	t.Parallel()
	provider := Provider{}
	_, err := provider.CreateCertificate(t.Context(), "web", certificateapi.PEM{})
	assert.ErrorIs(t, err, errCertificateManagerDisabled)
	_, err = provider.CreateCertificateVersion(t.Context(), "id", certificateapi.PEM{})
	assert.ErrorIs(t, err, errCertificateManagerDisabled)
	assert.ErrorIs(t, provider.DeleteCertificate(t.Context(), "id"), errCertificateManagerDisabled)
}
