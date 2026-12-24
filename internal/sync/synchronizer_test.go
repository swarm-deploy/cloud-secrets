package sync

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/moby/moby/api/types/swarm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	"go.uber.org/mock/gomock"
)

func TestSynchronizer_Sync(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		setup func(*engine.MockClient, *contracts.MockProvider)
		want  Result
	}{
		{
			name: "create missing secret",
			setup: func(engineClient *engine.MockClient, provider *contracts.MockProvider) {
				engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{}, nil)
				engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{}, nil)
				secret := contracts.Secret{Path: "prod/db/password", FullPath: "prod/db/password", VersionID: "version-1"}
				secret.GetPayload = func(context.Context) ([]byte, error) { return []byte("payload-1"), nil }
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{secret.Path: secret}, nil)
				engineClient.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
					Path:              "prod-db-password",
					Value:             []byte("payload-1"),
					ExternalPath:      "prod/db/password",
					ExternalVersionID: "version-1",
				}).Return(nil)
			},
			want: Result{Created: 1},
		},
		{
			name: "legacy external path equal to the Docker name does not block other secrets",
			setup: func(docker *engine.MockClient, provider *contracts.MockProvider) {
				const name, path = "prod-api-gateway-auth-tokens", "prod/api-gateway/auth-tokens"
				docker.EXPECT().ListServices(gomock.Any()).Return(nil, nil)
				docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
					name: {
						ID: "old", Path: name, Managed: true, ExternalPath: name,
						Versions: []engine.ExistingSecretVersion{
							{ID: "old", Name: name, Managed: true, ExternalID: "1", ExternalPath: name},
						},
					},
				}, nil)
				other := contracts.Secret{Path: "prod/db/password", FullPath: "prod/db/password", VersionID: "2"}
				other.GetPayload = func(context.Context) ([]byte, error) { return []byte("value"), nil }
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
					path:       {Path: path, FullPath: path, VersionID: "1", Labels: map[string]string{"type": "secret"}},
					other.Path: other,
				}, nil)
				docker.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
					Path: "prod-db-password", ExternalPath: other.FullPath, ExternalVersionID: "2", Value: []byte("value"),
				})
			},
			want: Result{Skipped: 1, Created: 1},
		},
		{
			name: "resume legacy Vault rotation and restore the parent with its external path",
			setup: func(docker *engine.MockClient, provider *contracts.MockProvider) {
				const name, path = "prod-db-password", "prod/db/password"
				secret := contracts.Secret{Path: path, FullPath: path, VersionID: "2", Labels: map[string]string{"type": "secret"}}
				docker.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
					newService("id", "api", engine.NewSecretRef("password", name, "old")),
				}, nil)
				docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
					name: {ID: "old", Path: name, Managed: true, Versions: []engine.ExistingSecretVersion{
						{ID: "old", Name: name, Managed: true, ExternalID: "1"},
						{ID: "staged", Name: name + "-2", Managed: true, ExternalID: "2"},
					}},
				}, nil)
				secret.GetPayload = func(context.Context) ([]byte, error) { return []byte("value"), nil }
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{path: secret}, nil)
				provider.EXPECT().Definition().Return(contracts.ProviderDefinition{LegacyEmptyExternalPath: true})
				switched := newService("id", "api", engine.NewSecretRef("password", name+"-2", "staged"))
				gomock.InOrder(
					docker.EXPECT().UpdateService(gomock.Any(), switched),
					docker.EXPECT().RemoveSecret(gomock.Any(), "old"),
					docker.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
						Path: name, ExternalPath: path, ExternalVersionID: "2", Value: []byte("value"), Labels: secret.Labels,
					}),
				)
			},
			want: Result{Updated: 1, RemovedSecrets: 1},
		},
		{
			name: "update secret version and rotate services",
			setup: func(engineClient *engine.MockClient, provider *contracts.MockProvider) {
				existingSecret := engine.ExistingSecret{
					ID:           "parent-secret-id",
					Path:         "prod-db-password",
					ExternalPath: "prod/db/password",
					Managed:      true,
					Versions: []engine.ExistingSecretVersion{
						{
							ID:         "parent-secret-id",
							ExternalID: "version-1",
						},
						{
							ID:         "old-version-secret-id",
							ExternalID: "version-0",
						},
					},
				}

				engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
					newService(
						"service-id",
						"api",
						engine.NewSecretRef("prod-db-password", "prod-db-password", "parent-secret-id"),
					),
				}, nil)
				engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
					"prod-db-password": &existingSecret,
				}, nil)
				secret := contracts.Secret{Path: "prod/db/password", FullPath: "prod/db/password", VersionID: "version-2"}
				secret.GetPayload = func(context.Context) ([]byte, error) { return []byte("payload-2"), nil }
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{secret.Path: secret}, nil)
				engineClient.EXPECT().CreateSecretVersion(
					gomock.Any(),
					existingSecret,
					engine.CreatingSecretVersion{
						Path:       "prod-db-password-version-2",
						ExternalID: "version-2",
						Value:      []byte("payload-2"),
					},
				).Return(engine.CreatedSecretVersion{
					ID:   "new-version-secret-id",
					Name: "prod-db-password-version-2",
				}, nil)
				engineClient.EXPECT().UpdateService(gomock.Any(), newService(
					"service-id",
					"api",
					engine.NewSecretRef("prod-db-password", "prod-db-password-version-2", "new-version-secret-id"),
				)).Return(nil)
				engineClient.EXPECT().RemoveSecret(gomock.Any(), "parent-secret-id").Return(nil)
				engineClient.EXPECT().RemoveSecret(gomock.Any(), "old-version-secret-id").Return(nil)
				engineClient.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
					Path:              "prod-db-password",
					Value:             []byte("payload-2"),
					ExternalPath:      "prod/db/password",
					ExternalVersionID: "version-2",
				}).Return(nil)
			},
			want: Result{Updated: 1, RemovedSecrets: 1, RemovedSecretVersions: 1},
		},

		{
			name: "update secret version preserves custom secret mount settings",
			setup: func(engineClient *engine.MockClient, provider *contracts.MockProvider) {
				existingSecret := engine.ExistingSecret{
					ID:           "parent-secret-id",
					Path:         "users-service-db-dsn",
					ExternalPath: "users/service/db/dsn",
					Managed:      true,
					Versions: []engine.ExistingSecretVersion{
						{ID: "parent-secret-id", ExternalID: "version-1"},
					},
				}

				originalRef := newCustomSecretRef(
					"/app/config/db-password",
					"1000",
					"1000",
					0400,
					"users-service-db-dsn",
					"parent-secret-id",
				)
				updatedRef := newCustomSecretRef(
					"/app/config/db-password",
					"1000",
					"1000",
					0400,
					"users-service-db-dsn-version-2",
					"new-version-secret-id",
				)

				engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
					newService("service-id", "api", originalRef),
				}, nil)
				engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
					"users-service-db-dsn": &existingSecret,
				}, nil)
				secret := contracts.Secret{Path: "users/service/db/dsn", FullPath: "users/service/db/dsn", VersionID: "version-2"}
				secret.GetPayload = func(context.Context) ([]byte, error) { return []byte("payload-2"), nil }
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{secret.Path: secret}, nil)
				engineClient.EXPECT().CreateSecretVersion(gomock.Any(), existingSecret, engine.CreatingSecretVersion{
					Path: "users-service-db-dsn-version-2", ExternalID: "version-2", Value: []byte("payload-2"),
				}).Return(engine.CreatedSecretVersion{ID: "new-version-secret-id", Name: "users-service-db-dsn-version-2"}, nil)
				engineClient.EXPECT().UpdateService(gomock.Any(), newService("service-id", "api", updatedRef)).Return(nil)
				engineClient.EXPECT().RemoveSecret(gomock.Any(), "parent-secret-id").Return(nil)
				engineClient.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
					Path: "users-service-db-dsn", Value: []byte("payload-2"), ExternalPath: "users/service/db/dsn", ExternalVersionID: "version-2",
				}).Return(nil)
			},
			want: Result{Updated: 1, RemovedSecrets: 1},
		},
		{
			name: "update secret version preserves duplicate secret references",
			setup: func(engineClient *engine.MockClient, provider *contracts.MockProvider) {
				existingSecret := engine.ExistingSecret{
					ID:           "test-secret-id",
					Path:         "test",
					ExternalPath: "test",
					Managed:      true,
					Versions: []engine.ExistingSecretVersion{
						{ID: "test-secret-id", ExternalID: "version-1"},
					},
				}

				originalRefA := newCustomSecretRef(
					"/run/secrets/a",
					"1000",
					"1000",
					0400,
					"test",
					"test-secret-id",
				)
				originalRefB := newCustomSecretRef(
					"/run/secrets/b",
					"2000",
					"3000",
					0440,
					"test",
					"test-secret-id",
				)
				updatedRefA := newCustomSecretRef(
					"/run/secrets/a",
					"1000",
					"1000",
					0400,
					"test-version-2",
					"new-version-secret-id",
				)
				updatedRefB := newCustomSecretRef(
					"/run/secrets/b",
					"2000",
					"3000",
					0440,
					"test-version-2",
					"new-version-secret-id",
				)

				engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
					newService("service-id", "api", originalRefA, originalRefB),
				}, nil)
				engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
					"test": &existingSecret,
				}, nil)
				secret := contracts.Secret{Path: "test", FullPath: "test", VersionID: "version-2"}
				secret.GetPayload = func(context.Context) ([]byte, error) { return []byte("payload-2"), nil }
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{secret.Path: secret}, nil)
				engineClient.EXPECT().CreateSecretVersion(gomock.Any(), existingSecret, engine.CreatingSecretVersion{
					Path: "test-version-2", ExternalID: "version-2", Value: []byte("payload-2"),
				}).Return(engine.CreatedSecretVersion{ID: "new-version-secret-id", Name: "test-version-2"}, nil)
				engineClient.EXPECT().UpdateService(
					gomock.Any(),
					newService("service-id", "api", updatedRefA, updatedRefB),
				).Return(nil)
				engineClient.EXPECT().RemoveSecret(gomock.Any(), "test-secret-id").Return(nil)
				engineClient.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
					Path: "test", Value: []byte("payload-2"), ExternalPath: "test", ExternalVersionID: "version-2",
				}).Return(nil)
			},
			want: Result{Updated: 1, RemovedSecrets: 1},
		},
		{
			name: "restore parent secret preserves custom secret mount settings",
			setup: func(engineClient *engine.MockClient, provider *contracts.MockProvider) {
				existingSecret := engine.ExistingSecret{
					ID:           "parent-secret-id",
					Path:         "users-service-db-dsn",
					ExternalPath: "users/service/db/dsn",
					Managed:      true,
					Versions: []engine.ExistingSecretVersion{
						{ID: "parent-secret-id", ExternalID: "version-2"},
						{ID: "old-version-secret-id", ExternalID: "version-1"},
					},
				}

				originalRef := newCustomSecretRef("/app/config/db-password", "1000", "1000", 0400, "users-service-db-dsn-version-1", "old-version-secret-id")
				updatedRef := newCustomSecretRef("/app/config/db-password", "1000", "1000", 0400, "users-service-db-dsn", "parent-secret-id")

				engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
					newService("service-id", "api", originalRef),
				}, nil)
				engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
					"users-service-db-dsn": &existingSecret,
				}, nil)
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
					"users/service/db/dsn": {Path: "users/service/db/dsn", FullPath: "users/service/db/dsn", VersionID: "version-2"},
				}, nil)
				engineClient.EXPECT().UpdateService(gomock.Any(), newService("service-id", "api", updatedRef)).Return(nil)
				engineClient.EXPECT().RemoveSecret(gomock.Any(), "old-version-secret-id").Return(nil)
			},
			want: Result{Skipped: 1, RemovedSecretVersions: 1},
		},
		{
			name: "remove old versions for managed secret on same version",
			setup: func(engineClient *engine.MockClient, provider *contracts.MockProvider) {
				existingSecret := engine.ExistingSecret{
					ID:           "parent-secret-id",
					Path:         "prod-db-password",
					ExternalPath: "prod/db/password",
					Managed:      true,
					Versions: []engine.ExistingSecretVersion{
						{
							ID:         "parent-secret-id",
							ExternalID: "version-2",
						},
						{
							ID:         "old-version-secret-id",
							ExternalID: "version-1",
						},
					},
				}

				engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
					newService(
						"service-id",
						"api",
						engine.NewSecretRef("prod-db-password", "prod-db-password-version-1", "old-version-secret-id"),
					),
				}, nil)
				engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
					"prod-db-password": &existingSecret,
				}, nil)
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
					"prod/db/password": {
						Path:      "prod/db/password",
						FullPath:  "prod/db/password",
						VersionID: "version-2",
					},
				}, nil)
				engineClient.EXPECT().UpdateService(gomock.Any(), newService(
					"service-id",
					"api",
					engine.NewSecretRef("prod-db-password", "prod-db-password", "parent-secret-id"),
				)).Return(nil)
				engineClient.EXPECT().RemoveSecret(gomock.Any(), "old-version-secret-id").Return(nil)
			},
			want: Result{Skipped: 1, RemovedSecretVersions: 1},
		},
		{
			name: "keep old versions for unmanaged secret on same version",
			setup: func(engineClient *engine.MockClient, provider *contracts.MockProvider) {
				existingSecret := engine.ExistingSecret{
					ID:           "parent-secret-id",
					Path:         "prod-db-password",
					ExternalPath: "prod/db/password",
					Versions: []engine.ExistingSecretVersion{
						{
							ID:         "parent-secret-id",
							ExternalID: "version-2",
						},
						{
							ID:         "old-version-secret-id",
							ExternalID: "version-1",
						},
					},
				}

				engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
					newService(
						"service-id",
						"api",
						engine.NewSecretRef("prod-db-password", "prod-db-password-version-1", "old-version-secret-id"),
					),
				}, nil)
				engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
					"prod-db-password": &existingSecret,
				}, nil)
				provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
					"prod/db/password": {
						Path:      "prod/db/password",
						FullPath:  "prod/db/password",
						VersionID: "version-2",
					},
				}, nil)
				engineClient.EXPECT().UpdateService(gomock.Any(), newService(
					"service-id",
					"api",
					engine.NewSecretRef("prod-db-password", "prod-db-password", "parent-secret-id"),
				)).Return(nil)
			},
			want: Result{Skipped: 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			engineClient := engine.NewMockClient(ctrl)
			provider := contracts.NewMockProvider(ctrl)

			tt.setup(engineClient, provider)

			synchronizer := NewSynchronizer(
				engineClient,
				provider,
				metrics.NewGroup(metrics.CreateGroupParams{Namespace: "test"}).Secrets,
				false,
				secretname.FolderDelimiter('-'),
			)

			got, err := synchronizer.Sync(context.Background())
			if !assert.NoError(t, err) {
				return
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSynchronizer_Sync_CleanupOrphanedManagedSecrets(t *testing.T) {
	t.Parallel()

	existingSecret := engine.ExistingSecret{
		ID:      "parent-secret-id",
		Path:    "prod-db-password",
		Managed: true,
		Versions: []engine.ExistingSecretVersion{
			{
				ID:         "parent-secret-id",
				ExternalID: "version-2",
			},
			{
				ID:         "old-version-secret-id",
				ExternalID: "version-1",
			},
		},
	}

	ctrl := gomock.NewController(t)
	engineClient := engine.NewMockClient(ctrl)
	provider := contracts.NewMockProvider(ctrl)

	engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{}, nil).Times(2)
	engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
		"prod-db-password": &existingSecret,
	}, nil).Times(2)
	provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{}, nil)
	engineClient.EXPECT().RemoveSecret(gomock.Any(), "parent-secret-id").Return(nil)
	engineClient.EXPECT().RemoveSecret(gomock.Any(), "old-version-secret-id").Return(nil)

	synchronizer := NewSynchronizer(
		engineClient,
		provider,
		metrics.NewGroup(metrics.CreateGroupParams{Namespace: "test"}).Secrets,
		true,
		secretname.FolderDelimiter('-'),
	)

	got, err := synchronizer.Sync(context.Background())
	if !assert.NoError(t, err) {
		return
	}

	assert.Equal(t, Result{RemovedSecrets: 1, RemovedSecretVersions: 1}, got)
}

func TestSynchronizer_Sync_KeepManagedSecretUsedByServiceID(t *testing.T) {
	t.Parallel()

	existingSecret := engine.ExistingSecret{
		ID:      "parent-secret-id",
		Path:    "prod-db-password",
		Managed: true,
		Versions: []engine.ExistingSecretVersion{
			{
				ID:         "parent-secret-id",
				ExternalID: "version-2",
			},
			{
				ID:         "old-version-secret-id",
				ExternalID: "version-1",
			},
		},
	}

	ctrl := gomock.NewController(t)
	engineClient := engine.NewMockClient(ctrl)
	provider := contracts.NewMockProvider(ctrl)

	engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
		newService(
			"service-id",
			"api",
			newSecretRef("mounted-name", "prod-db-password-version-1", "old-version-secret-id"),
		),
	}, nil).Times(2)
	engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
		"prod-db-password": &existingSecret,
	}, nil).Times(2)
	provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{}, nil)

	synchronizer := NewSynchronizer(
		engineClient,
		provider,
		metrics.NewGroup(metrics.CreateGroupParams{Namespace: "test"}).Secrets,
		true,
		secretname.FolderDelimiter('-'),
	)

	got, err := synchronizer.Sync(context.Background())
	if !assert.NoError(t, err) {
		return
	}

	assert.Equal(t, Result{}, got)
}

func TestSynchronizer_Sync_KeepManagedSecretPresentInExternalSource(t *testing.T) {
	t.Parallel()

	existingSecret := engine.ExistingSecret{
		ID:      "parent-secret-id",
		Path:    "prod-db-password",
		Managed: true,
		Versions: []engine.ExistingSecretVersion{
			{
				ID:         "parent-secret-id",
				ExternalID: "version-2",
			},
			{
				ID:         "old-version-secret-id",
				ExternalID: "version-1",
			},
		},
	}

	ctrl := gomock.NewController(t)
	engineClient := engine.NewMockClient(ctrl)
	provider := contracts.NewMockProvider(ctrl)

	engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{}, nil).Times(2)
	engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
		"prod-db-password": &existingSecret,
	}, nil).Times(2)
	provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
		"prod/db/password": {
			Path:      "prod/db/password",
			FullPath:  "prod/db/password",
			VersionID: "version-2",
		},
	}, nil)
	engineClient.EXPECT().RemoveSecret(gomock.Any(), "old-version-secret-id").Return(nil)

	synchronizer := NewSynchronizer(
		engineClient,
		provider,
		metrics.NewGroup(metrics.CreateGroupParams{Namespace: "test"}).Secrets,
		true,
		secretname.FolderDelimiter('-'),
	)

	got, err := synchronizer.Sync(context.Background())
	if !assert.NoError(t, err) {
		return
	}

	assert.Equal(t, Result{Skipped: 1, RemovedSecretVersions: 1}, got)
}

func TestSynchronizer_Sync_SkipUnmanagedOrphanedSecretCleanup(t *testing.T) {
	t.Parallel()

	existingSecret := engine.ExistingSecret{
		ID:   "parent-secret-id",
		Path: "prod-db-password",
		Versions: []engine.ExistingSecretVersion{
			{
				ID: "parent-secret-id",
			},
			{
				ID: "old-version-secret-id",
			},
		},
	}

	ctrl := gomock.NewController(t)
	engineClient := engine.NewMockClient(ctrl)
	provider := contracts.NewMockProvider(ctrl)

	engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{}, nil).Times(2)
	engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
		"prod-db-password": &existingSecret,
	}, nil).Times(2)
	provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{}, nil)

	synchronizer := NewSynchronizer(
		engineClient,
		provider,
		metrics.NewGroup(metrics.CreateGroupParams{Namespace: "test"}).Secrets,
		true,
		secretname.FolderDelimiter('-'),
	)

	got, err := synchronizer.Sync(context.Background())
	if !assert.NoError(t, err) {
		return
	}

	assert.Equal(t, Result{}, got)
}

func TestSynchronizer_Sync_SkipNotFoundOnRemoveSecret(t *testing.T) {
	t.Parallel()

	existingSecret := engine.ExistingSecret{
		ID:           "parent-secret-id",
		Path:         "prod-db-password",
		ExternalPath: "prod/db/password",
		Managed:      true,
		Versions: []engine.ExistingSecretVersion{
			{
				ID:         "parent-secret-id",
				ExternalID: "version-2",
			},
			{
				ID:         "old-version-secret-id",
				ExternalID: "version-1",
			},
		},
	}

	ctrl := gomock.NewController(t)
	engineClient := engine.NewMockClient(ctrl)
	provider := contracts.NewMockProvider(ctrl)

	engineClient.EXPECT().ListServices(gomock.Any()).Return([]swarm.Service{
		newService(
			"service-id",
			"api",
			engine.NewSecretRef("prod-db-password", "prod-db-password-version-1", "old-version-secret-id"),
		),
	}, nil)
	engineClient.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{
		"prod-db-password": &existingSecret,
	}, nil)
	provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
		"prod/db/password": {
			Path:      "prod/db/password",
			FullPath:  "prod/db/password",
			VersionID: "version-2",
		},
	}, nil)
	engineClient.EXPECT().UpdateService(gomock.Any(), newService(
		"service-id",
		"api",
		engine.NewSecretRef("prod-db-password", "prod-db-password", "parent-secret-id"),
	)).Return(nil)
	engineClient.EXPECT().RemoveSecret(gomock.Any(), "old-version-secret-id").Return(
		&engine.SecretNotFoundError{ID: "old-version-secret-id"},
	)

	synchronizer := NewSynchronizer(
		engineClient,
		provider,
		metrics.NewGroup(metrics.CreateGroupParams{Namespace: "test"}).Secrets,
		false,
		secretname.FolderDelimiter('-'),
	)

	got, err := synchronizer.Sync(context.Background())
	if !assert.NoError(t, err) {
		return
	}

	assert.Equal(t, Result{Skipped: 1}, got)
}

func newService(id string, name string, secrets ...*swarm.SecretReference) swarm.Service { //nolint:unparam // test
	return swarm.Service{
		ID: id,
		Spec: swarm.ServiceSpec{
			Annotations: swarm.Annotations{
				Name: name,
			},
			TaskTemplate: swarm.TaskSpec{
				ContainerSpec: &swarm.ContainerSpec{
					Secrets: secrets,
				},
			},
		},
	}
}

func newCustomSecretRef(
	fileName string,
	uid string,
	gid string,
	mode os.FileMode,
	secretName string,
	id string,
) *swarm.SecretReference {
	return &swarm.SecretReference{
		File: &swarm.SecretReferenceFileTarget{
			Name: fileName,
			UID:  uid,
			GID:  gid,
			Mode: mode,
		},
		SecretName: secretName,
		SecretID:   id,
	}
}

func newSecretRef(fileName string, secretName string, id string) *swarm.SecretReference {
	return &swarm.SecretReference{
		File: &swarm.SecretReferenceFileTarget{
			Name: fileName,
			UID:  "0",
			GID:  "0",
			Mode: 0444,
		},
		SecretName: secretName,
		SecretID:   id,
	}
}

func TestVaultNameCollisionReportsBothPaths(t *testing.T) {
	t.Parallel()
	provider := contracts.NewMockProvider(gomock.NewController(t))
	provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
		"prod/api-token": {Path: "prod/api-token"},
		"prod-api/token": {Path: "prod-api/token"},
	}, nil)
	s := Synchronizer{secretProvider: provider, folderDelimiter: secretname.FolderDelimiterDash}
	err := s.loadExternalState(t.Context(), &syncPayload{})
	require.ErrorContains(t, err, "prod/api-token")
	assert.ErrorContains(t, err, "prod-api/token")
	assert.ErrorContains(t, err, "prod-api-token")
}

func TestStagedVersionIndex(t *testing.T) {
	t.Parallel()
	const path = "prod/db/password"
	for _, tt := range []struct {
		name, parentPath, stagedPath string
		legacy                       bool
		want                         int
	}{
		{"matching path", path, path, false, 1},
		{"legacy Vault", "", "", true, 1},
		{"different path", "", "prod-db/password", true, -1},
		{"only temporary path missing", path, "", true, -1},
		{"provider requiring a path", "", "", false, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			provider := contracts.NewMockProvider(gomock.NewController(t))
			if tt.parentPath == "" && tt.stagedPath == "" {
				provider.EXPECT().Definition().Return(contracts.ProviderDefinition{LegacyEmptyExternalPath: tt.legacy})
			}
			s := Synchronizer{secretProvider: provider}
			parent := &engine.ExistingSecret{ID: "parent", ExternalPath: tt.parentPath, Versions: []engine.ExistingSecretVersion{
				{ID: "parent", Managed: true, ExternalID: "2", ExternalPath: tt.parentPath},
				{ID: "staged", Managed: true, ExternalID: "2", ExternalPath: tt.stagedPath},
			}}
			assert.Equal(t, tt.want, s.stagedVersionIndex(parent, contracts.Secret{FullPath: path, VersionID: "2"}))
		})
	}
}

func TestRotationReservesStableAndPhysicalNames(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"incoming stable name", "existing physical name", "case collision"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			docker := engine.NewMockClient(ctrl)
			provider := contracts.NewMockProvider(ctrl)
			group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "rotation"})
			s := NewSynchronizer(docker, provider, group.Secrets, false, secretname.FolderDelimiterDash)
			parent := engine.ExistingSecret{ID: "old", Path: "x", Managed: true, Versions: []engine.ExistingSecretVersion{
				{ID: "old", Name: "x", Managed: true, ExternalID: "old"},
			}}
			load := func(context.Context) ([]byte, error) { return []byte("synthetic"), nil }
			incoming := map[string]contracts.Secret{"x": {Path: "x", VersionID: "v", GetPayload: load}}
			if scenario == "existing physical name" {
				parent.Versions = append(parent.Versions, engine.ExistingSecretVersion{
					ID: "temp", Name: "X-v", Managed: true, ExternalID: "other",
				})
				docker.EXPECT().RemoveSecret(gomock.Any(), "temp").Return(nil)
			} else {
				name := "x-v"
				if scenario == "case collision" {
					name = "X-V"
				}
				incoming[name] = contracts.Secret{Path: name, VersionID: "v", GetPayload: load}
				docker.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
					Path: name, Value: []byte("synthetic"), ExternalVersionID: "v",
				}).Return(nil)
			}
			docker.EXPECT().ListServices(gomock.Any()).Return(nil, nil)
			docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{"x": &parent}, nil)
			provider.EXPECT().ListSecrets(gomock.Any()).Return(incoming, nil)
			docker.EXPECT().CreateSecretVersion(gomock.Any(), parent, gomock.Any()).DoAndReturn(
				func(_ context.Context, _ engine.ExistingSecret, version engine.CreatingSecretVersion) (engine.CreatedSecretVersion, error) {
					assert.NoError(t, uuid.Validate(version.Path))
					return engine.CreatedSecretVersion{ID: "new", Name: version.Path}, nil
				})
			docker.EXPECT().RemoveSecret(gomock.Any(), "old").Return(nil)
			docker.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
				Path: "x", Value: []byte("synthetic"), ExternalVersionID: "v",
			}).Return(nil)
			result, err := s.Sync(t.Context())
			require.NoError(t, err)
			assert.Equal(t, 1, result.Updated)
		})
	}
}

func TestIncomingStableNameAlreadyOccupied(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"x-v", "X-V"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			provider := contracts.NewMockProvider(gomock.NewController(t))
			s := Synchronizer{secretProvider: provider, folderDelimiter: secretname.FolderDelimiterDash}
			provider.EXPECT().ListSecrets(gomock.Any()).Return(map[string]contracts.Secret{
				name: {Path: name, VersionID: "v"},
			}, nil)
			payload := &syncPayload{reservedNames: map[string]struct{}{"x-v": {}}}
			err := s.loadExternalState(t.Context(), payload)
			require.ErrorContains(t, err, "occupied")
			assert.Nil(t, payload.externalSecrets)
		})
	}
}
