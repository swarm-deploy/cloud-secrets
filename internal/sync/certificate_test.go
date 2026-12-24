package sync

import (
	"context"
	"errors"
	"testing"

	"github.com/moby/moby/api/types/swarm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	"go.uber.org/mock/gomock"
)

func TestCertificateRotation(t *testing.T) {
	t.Parallel()
	const path = "certs-production-web"
	const oldPath = "certificate-manager/cert-id"

	for _, tt := range []struct {
		name       string
		recreate   bool
		resume     bool
		payloadErr error
	}{
		{name: "rotate"},
		{name: "recreate with the same name and version number but a new certificate ID", recreate: true},
		{name: "resume after creating the temporary secret", resume: true},
		{name: "retrieval failure leaves service unchanged", payloadErr: errors.New("bundle unavailable")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			docker := engine.NewMockClient(ctrl)
			provider := contracts.NewMockProvider(ctrl)
			group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "certificate_test"})
			s := NewSynchronizer(docker, provider, group.Secrets, false, secretname.FolderDelimiterDash)
			labels := map[string]string{"type": "certificate", "certificate.domains": "domain.com", "expires_at": "2030-01-01T00:00:00Z"}
			bundle := []byte("PEM bundle")
			externalPath, versionID := oldPath, "cert-id-2"
			if tt.recreate {
				externalPath, versionID = "certificate-manager/new-id", "new-id-1"
			}
			temporaryName := path + "-" + versionID
			external := map[string]contracts.Secret{path: {Path: path, FullPath: externalPath, VersionID: versionID, Labels: labels}}
			parent := engine.ExistingSecret{ID: "old", Path: path, ExternalPath: oldPath, Managed: true,
				Versions: []engine.ExistingSecretVersion{{
					ID: "old", Type: "certificate", ExternalID: "cert-id-1", ExternalPath: oldPath, Managed: true,
				}}}
			staged := engine.ExistingSecretVersion{ID: "temporary", Type: "certificate", Name: temporaryName,
				LogicalPath: path, ExternalID: versionID, ExternalPath: externalPath, Managed: true}
			if tt.resume {
				staged.Name = "084b93db-c007-4801-901b-8227d44f357c"
				parent.Versions = append(parent.Versions, staged)
			}
			service := func(name, id string) swarm.Service {
				return newService("service", "web", engine.NewSecretRef("tls.pem", name, id))
			}
			services := []swarm.Service{service(path, "old")}
			if tt.resume {
				services = append(services, newService("switched", "proxy", engine.NewSecretRef("tls.pem", staged.Name, staged.ID)))
			}
			docker.EXPECT().ListServices(gomock.Any()).Return(services, nil)
			docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{path: &parent}, nil)
			secret := external[path]
			secret.GetPayload = func(context.Context) ([]byte, error) { return bundle, tt.payloadErr }
			external[path] = secret
			provider.EXPECT().ListSecrets(gomock.Any()).Return(external, nil)
			if tt.payloadErr != nil {
				_, err := s.Sync(t.Context())
				require.ErrorIs(t, err, tt.payloadErr)
				return
			}
			if !tt.resume {
				source := parent
				source.ExternalPath = externalPath
				docker.EXPECT().CreateSecretVersion(gomock.Any(), source, engine.CreatingSecretVersion{
					Path: temporaryName, ExternalID: versionID, Value: bundle, Labels: labels,
				}).Return(engine.CreatedSecretVersion{ID: staged.ID, Name: staged.Name}, nil)
			}
			gomock.InOrder(
				docker.EXPECT().UpdateService(gomock.Any(), service(staged.Name, staged.ID)).Return(nil),
				docker.EXPECT().RemoveSecret(gomock.Any(), "old").Return(nil),
				docker.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
					Path: path, ExternalPath: externalPath, ExternalVersionID: versionID, Value: bundle, Labels: labels,
				}).Return(nil),
			)
			result, err := s.Sync(t.Context())
			require.NoError(t, err)
			assert.Equal(t, Result{Updated: 1, RemovedSecrets: 1}, result)

			// The following sync moves the service back to the restored logical name.
			restored := engine.ExistingSecret{ID: "restored", Path: path, ExternalPath: externalPath, Managed: true,
				Versions: []engine.ExistingSecretVersion{{ID: "restored", Type: "certificate", ExternalID: versionID, ExternalPath: externalPath}, staged}}
			docker.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{service(staged.Name, staged.ID)}, nil)
			docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{path: &restored}, nil)
			provider.EXPECT().ListSecrets(gomock.Any()).Return(external, nil)
			gomock.InOrder(
				docker.EXPECT().UpdateService(gomock.Any(), service(path, "restored")).Return(nil),
				docker.EXPECT().RemoveSecret(gomock.Any(), staged.ID).Return(nil),
			)
			result, err = s.Sync(t.Context())
			require.NoError(t, err)
			assert.Equal(t, Result{Skipped: 1, RemovedSecretVersions: 1}, result)
		})
	}
}

func TestCertificateLabelsOnInitialCreation(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	engineClient := engine.NewMockClient(ctrl)
	provider := contracts.NewMockProvider(ctrl)
	labels := map[string]string{"type": "certificate"}
	path := "certs-web"
	engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{}, nil)
	engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{}, nil)
	secret := contracts.Secret{Path: path, FullPath: "external", VersionID: "cert-id-1", Labels: labels}
	secret.GetPayload = func(context.Context) ([]byte, error) { return []byte("PEM"), nil }
	provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{path: secret}, nil)
	engineClient.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{Path: path, ExternalPath: "external",
		ExternalVersionID: "cert-id-1", Value: []byte("PEM"), Labels: labels}).Return(nil)
	s := NewSynchronizer(engineClient, provider, metrics.NewGroup(metrics.CreateGroupParams{Namespace: "certificate_test"}).Secrets, false, secretname.FolderDelimiterDash)
	result, err := s.Sync(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, result.Created)
}

func TestCertificateNormalizedNameCollision(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, path string
		delimiter  secretname.FolderDelimiter
		wantErr    bool
	}{
		{"dash collision", "certs/web", secretname.FolderDelimiterDash, true},
		{"different case", "certs-Web", secretname.FolderDelimiterDash, true},
		{"different case and folder", "Certs/WEB", secretname.FolderDelimiterDash, true},
		{"underscore remains distinct", "certs/web", secretname.FolderDelimiterUnderscore, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider := contracts.NewMockProvider(gomock.NewController(t))
			provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
				"cert":     {Path: "certs-web", FullPath: "certificate-manager/cert"},
				"ordinary": {Path: tt.path, FullPath: tt.path},
			}, nil)
			s := &Synchronizer{secretProvider: provider, folderDelimiter: tt.delimiter}
			payload := &syncPayload{}
			err := s.loadExternalState(t.Context(), payload)
			if tt.wantErr {
				require.ErrorContains(t, err, "same Docker secret")
				assert.ErrorContains(t, err, tt.path)
				assert.ErrorContains(t, err, "certificate-manager/cert")
				assert.Nil(t, payload.externalSecrets)
			} else {
				require.NoError(t, err)
				assert.Len(t, payload.externalSecrets, 2)
			}
		})
	}
}

func TestSecretTypeChange(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, existing, incoming string
		wantErr                  bool
	}{
		{"legacy secret stays a secret", "", "secret", false},
		{"legacy secret to certificate", "", "certificate", true},
		{"secret to certificate", "secret", "certificate", true},
		{"certificate to secret", "certificate", "secret", true},
		{"certificate to untyped secret", "certificate", "", true},
		{"certificate rotation", "certificate", "certificate", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			provider := contracts.NewMockProvider(gomock.NewController(t))
			path, name := "certs/Web", "certs-Web"
			if tt.incoming == "certificate" {
				path, name = "certs-web", "certs-web"
			}
			provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
				path: {Path: path, Labels: map[string]string{"type": tt.incoming}},
			}, nil)
			s := &Synchronizer{secretProvider: provider, folderDelimiter: secretname.FolderDelimiterDash}
			payload := &syncPayload{swarmSecretsMap: map[string]*engine.ExistingSecret{
				"certs-web": {ID: "old", Managed: true, Versions: []engine.ExistingSecretVersion{{ID: "old", Type: tt.existing}}},
			}}
			err := s.loadExternalState(t.Context(), payload)
			if tt.wantErr {
				require.ErrorContains(t, err, name)
				assert.ErrorContains(t, err, "type")
				assert.Nil(t, payload.externalSecrets)
				return
			}
			require.NoError(t, err)
			assert.Len(t, payload.externalSecrets, 1)
		})
	}
}
