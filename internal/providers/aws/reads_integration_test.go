package aws

import (
	"context"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/moby/moby/api/types/swarm"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	syncer "github.com/swarm-deploy/cloud-secrets/internal/sync"
	"go.uber.org/mock/gomock"
)

func TestIntegrationSharedDocumentReads(t *testing.T) {
	ctrl := gomock.NewController(t)
	client := NewMockClient(ctrl)

	provider := newProviderWithClient(Config{Region: "eu-north-1", SecretPrefix: "cloud-secrets-e2e/run/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}, client)
	ctx := context.Background()
	name := "cloud-secrets-e2e/run/postgres"
	arn := "arn:aws:secretsmanager:eu-north-1:123456789012:secret:" + name + "-abcdef"
	version := "01234567890123456789012345678901"
	tag := "username password"
	reads := 0
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
		return &secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{{Name: &name, ARN: &arn, SecretVersionsToStages: map[string][]string{version: {"AWSCURRENT"}}, Tags: []types.Tag{{Key: sdkaws.String("cloud-secrets.extract"), Value: &tag}}}}}, nil
	})
	client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Times(2).DoAndReturn(func(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
		reads++
		require.Equal(t, arn, sdkaws.ToString(in.SecretId))
		require.Equal(t, version, sdkaws.ToString(in.VersionId))
		require.Equal(t, "AWSCURRENT", sdkaws.ToString(in.VersionStage))
		return &secretsmanager.GetSecretValueOutput{ARN: &arn, Name: &name, VersionId: &version, VersionStages: []string{"AWSCURRENT"}, SecretString: sdkaws.String(`{"username":"synthetic-user","password":"synthetic-password","extra":42}`)}, nil
	})
	secrets, err := provider.ListSecrets(ctx)
	require.NoError(t, err)
	_, err = secrets["postgres-username"].GetPayload(ctx)
	require.NoError(t, err)
	_, err = secrets["postgres-password"].GetPayload(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, reads, "one shared load for selected fields")
	_, err = provider.ListSecrets(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, reads, "unchanged listing must not fetch")
	tag = "username password extra"
	secrets, err = provider.ListSecrets(ctx)
	require.NoError(t, err)
	_, err = secrets["postgres-extra"].GetPayload(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, reads, "adding one field requires one fetch")
	tag = "username extra"
	_, err = provider.ListSecrets(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, reads, "removing a field must not fetch")
}

func TestIntegrationAllFieldsReadCache(t *testing.T) {
	ctrl := gomock.NewController(t)
	client := NewMockClient(ctrl)
	provider := newProviderWithClient(Config{Region: "eu-north-1", SecretPrefix: "cloud-secrets-e2e/run/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}, client)
	ctx := context.Background()
	name := "cloud-secrets-e2e/run/postgres"
	arn := "arn:aws:secretsmanager:eu-north-1:123456789012:secret:" + name + "-abcdef"
	version := "01234567890123456789012345678901"
	reads := 0
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
		return &secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{{Name: &name, ARN: &arn, SecretVersionsToStages: map[string][]string{version: {"AWSCURRENT"}}, Tags: []types.Tag{{Key: sdkaws.String("cloud-secrets.extract"), Value: sdkaws.String("@all")}}}}}, nil
	})
	client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Times(2).DoAndReturn(func(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
		reads++
		require.Equal(t, version, sdkaws.ToString(in.VersionId))
		return &secretsmanager.GetSecretValueOutput{ARN: &arn, Name: &name, VersionId: &version, VersionStages: []string{"AWSCURRENT"}, SecretString: sdkaws.String(`{"username":"synthetic-user","password":"synthetic-password"}`)}, nil
	})
	secrets, err := provider.ListSecrets(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, reads, "cold @all discovery")
	_, err = secrets["postgres-username"].GetPayload(ctx)
	require.NoError(t, err)
	_, err = secrets["postgres-password"].GetPayload(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, reads, "reuse discovery payload")
	_, err = provider.ListSecrets(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, reads, "warm unchanged @all listing")
	version = "11234567890123456789012345678901"
	secrets, err = provider.ListSecrets(ctx)
	require.NoError(t, err)
	_, err = secrets["postgres-username"].GetPayload(ctx)
	require.NoError(t, err)
	_, err = secrets["postgres-password"].GetPayload(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, reads, "rotation discovers and loads once")
}

// TestIntegrationReadCountsThroughSynchronizer measures the SDK boundary while
// the real synchronization pipeline operates on a generated engine mock.
func TestIntegrationReadCountsThroughSynchronizer(t *testing.T) {
	ctrl := gomock.NewController(t)
	client := NewMockClient(ctrl)
	provider := newProviderWithClient(Config{Region: "eu-north-1", SecretPrefix: "cloud-secrets-e2e/run/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}, client)
	docker := engine.NewMockClient(ctrl)
	ctx := context.Background()
	name := "cloud-secrets-e2e/run/postgres"
	arn := "arn:aws:secretsmanager:eu-north-1:123456789012:secret:" + name + "-abcdef"
	version := "01234567890123456789012345678901"
	tag := "username password"
	reads := 0
	state := map[string]*engine.ExistingSecret{}
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
		return &secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{{Name: &name, ARN: &arn, SecretVersionsToStages: map[string][]string{version: {"AWSCURRENT"}}, Tags: []types.Tag{{Key: sdkaws.String("cloud-secrets.extract"), Value: &tag}}}}}, nil
	})
	client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Times(4).DoAndReturn(func(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
		reads++
		require.Equal(t, version, sdkaws.ToString(in.VersionId))
		require.Equal(t, "AWSCURRENT", sdkaws.ToString(in.VersionStage))
		return &secretsmanager.GetSecretValueOutput{ARN: &arn, Name: &name, VersionId: &version, VersionStages: []string{"AWSCURRENT"}, SecretString: sdkaws.String(`{"username":"synthetic-user","password":"synthetic-password","extra":42}`)}, nil
	})
	docker.EXPECT().ListServices(gomock.Any()).AnyTimes().Return([]swarm.Service{}, nil)
	docker.EXPECT().MapSecrets(gomock.Any()).AnyTimes().DoAndReturn(func(context.Context) (map[string]*engine.ExistingSecret, error) { return state, nil })
	docker.EXPECT().CreateSecret(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(_ context.Context, spec engine.CreatingSecret) error {
		v := engine.ExistingSecretVersion{ID: spec.Path, Name: spec.Path, ExternalPath: spec.ExternalPath, ExternalID: spec.ExternalVersionID, Managed: true, Type: "secret"}
		state[spec.Path] = &engine.ExistingSecret{ID: spec.Path, Path: spec.Path, ExternalPath: spec.ExternalPath, Managed: true, Versions: []engine.ExistingSecretVersion{v}}
		return nil
	})
	docker.EXPECT().CreateSecretVersion(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(_ context.Context, parent engine.ExistingSecret, _ engine.CreatingSecretVersion) (engine.CreatedSecretVersion, error) {
		return engine.CreatedSecretVersion{ID: parent.ID + "-stage", Name: parent.Path + "-stage"}, nil
	})
	docker.EXPECT().RemoveSecret(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(_ context.Context, id string) error { delete(state, id); return nil })
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "integration"})
	synchronizer := syncer.NewSynchronizer(docker, provider, group.Secrets, false, secretname.FolderDelimiterDash)
	result, err := synchronizer.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, result.Created)
	require.Equal(t, 1, reads)
	result, err = synchronizer.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, result.Skipped)
	require.Equal(t, 1, reads)
	tag = "username password extra"
	result, err = synchronizer.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, result.Created)
	require.Equal(t, 2, reads)
	tag = "username extra"
	result, err = synchronizer.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, result.Skipped)
	require.Equal(t, 2, reads)
	tag = "@all"
	result, err = synchronizer.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 3, result.Skipped)
	require.Equal(t, 3, reads, "cold @all discovery")
	result, err = synchronizer.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 3, result.Skipped)
	require.Equal(t, 3, reads, "warm @all")
	version = "11234567890123456789012345678901"
	result, err = synchronizer.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, 3, result.Updated)
	require.Equal(t, 4, reads, "rotation loads once")
}

func TestSyncReadsEachDocumentWhenNeeded(t *testing.T) {
	t.Parallel()
	p, client := testProvider(t)
	docker := engine.NewMockClient(gomock.NewController(t))
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_lazy"})
	s := syncer.NewSynchronizer(docker, p, group.Secrets, true, p.cfg.FolderDelimiter)
	entries := []types.SecretListEntry{testEntry(testName, ""), testEntry("production/redis", "")}
	docker.EXPECT().ListServices(gomock.Any()).Return(nil, nil)
	docker.EXPECT().MapSecrets(gomock.Any()).Return(nil, nil)
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{SecretList: entries}, nil)

	// Map iteration order is unspecified. Whichever document is read first must be written before the next read.
	var first types.SecretListEntry
	gomock.InOrder(
		client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
				for _, entry := range entries {
					if *entry.ARN == *in.SecretId {
						first = entry
						return testGet("synthetic"), nil
					}
				}
				t.Fatal("unexpected AWS secret")
				return nil, nil
			}),
		docker.EXPECT().CreateSecret(gomock.Any(), gomock.Any()).Do(func(_ context.Context, spec engine.CreatingSecret) {
			require.Equal(t, *first.Name, spec.ExternalPath)
			require.Equal(t, testVersion, spec.ExternalVersionID)
		}),
		client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(nil, context.DeadlineExceeded),
	)
	result, err := s.Sync(t.Context())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, 1, result.Created)
}

func TestSyncFieldCaseChange(t *testing.T) {
	t.Parallel()
	const oldName, newName = "postgres-password", "postgres-Password"
	for _, tc := range []struct {
		name, tag, previousVersion, document string
	}{
		{"renamed key", "@all", "previous", `{"Password":"new"}`},
		{"tag change within a version", "Password", testVersion, `{"password":"old","Password":"new"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, client := testProvider(t)
			docker := engine.NewMockClient(gomock.NewController(t))
			group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_case"})
			s := syncer.NewSynchronizer(docker, p, group.Secrets, true, p.cfg.FolderDelimiter)
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Times(2).
				Return(&secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{testEntry(testName, tc.tag)}}, nil)
			client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(tc.document), nil)

			parent := func(id, name, version string) *engine.ExistingSecret {
				return &engine.ExistingSecret{ID: id, Path: name, ExternalPath: testName, Managed: true,
					Versions: []engine.ExistingSecretVersion{{
						ID: id, Name: name, LogicalPath: name, ExternalPath: testName, ExternalID: version, Managed: true,
					}}}
			}
			service := func(name, id string) swarm.Service {
				svc := swarm.Service{ID: "api"}
				svc.Spec.TaskTemplate.ContainerSpec = &swarm.ContainerSpec{Secrets: []*swarm.SecretReference{
					engine.NewSecretRef("password", name, id),
				}}
				return svc
			}
			old := parent("old", oldName, tc.previousVersion)
			restored := parent("restored", newName, testVersion)
			staged := engine.CreatedSecretVersion{ID: "staged", Name: newName + "-" + testVersion}
			rotated := *restored
			rotated.Versions = append(rotated.Versions, engine.ExistingSecretVersion{
				ID: staged.ID, Name: staged.Name, LogicalPath: newName, ExternalID: testVersion, ExternalPath: testName, Managed: true,
			})
			state := func(secret *engine.ExistingSecret, services ...swarm.Service) {
				docker.EXPECT().ListServices(gomock.Any()).Return(services, nil)
				docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{oldName: secret}, nil)
			}
			state(old, service(oldName, old.ID))
			state(&rotated, service(staged.Name, staged.ID))
			state(&rotated, service(staged.Name, staged.ID))
			state(restored)
			labels := map[string]string{"type": "secret"}
			source := *old
			source.Path = newName
			gomock.InOrder(
				docker.EXPECT().CreateSecretVersion(gomock.Any(), source, engine.CreatingSecretVersion{
					Path: staged.Name, ExternalID: testVersion, Value: []byte("new"), Description: "description", Labels: labels,
				}).Return(staged, nil),
				docker.EXPECT().UpdateService(gomock.Any(), service(staged.Name, staged.ID)),
				docker.EXPECT().RemoveSecret(gomock.Any(), old.ID),
				docker.EXPECT().CreateSecret(gomock.Any(), engine.CreatingSecret{
					Path: newName, ExternalPath: testName, ExternalVersionID: testVersion,
					Value: []byte("new"), Description: "description", Labels: labels,
				}),
				docker.EXPECT().UpdateService(gomock.Any(), service(newName, restored.ID)),
				docker.EXPECT().RemoveSecret(gomock.Any(), staged.ID),
			)
			result, err := s.Sync(t.Context())
			require.NoError(t, err)
			require.Equal(t, syncer.Result{Updated: 1, RemovedSecrets: 1}, result)
			result, err = s.Sync(t.Context())
			require.NoError(t, err)
			require.Equal(t, syncer.Result{Skipped: 1, RemovedSecretVersions: 1}, result)
		})
	}
}

func TestSyncCleanupOnFirstListing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                                string
		scheduled, noCurrent, used, cleanup bool
		removed                             int
	}{
		{"scheduled deletion", true, false, false, true, 1},
		{"no current version", false, true, false, true, 1},
		{"removed from extract tag", false, false, false, true, 1},
		{"field still in use", false, false, true, true, 0},
		{"cleanup disabled", true, false, false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, client := testProvider(t)
			docker := engine.NewMockClient(gomock.NewController(t))
			group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_cleanup"})
			s := syncer.NewSynchronizer(docker, p, group.Secrets, tc.cleanup, p.cfg.FolderDelimiter)
			entry := testEntry(testName, "username")
			state := map[string]*engine.ExistingSecret{}
			add := func(name string) {
				state[name] = &engine.ExistingSecret{
					ID: name, Path: name, ExternalPath: testName, Managed: true,
					Versions: []engine.ExistingSecretVersion{{
						ID: name, Name: name, Managed: true, ExternalPath: testName, ExternalID: testVersion,
					}},
				}
			}
			add("postgres-password")
			if tc.noCurrent {
				entry.SecretVersionsToStages = nil
			} else if tc.scheduled {
				entry.DeletedDate = sdkaws.Time(time.Now())
			} else {
				add("postgres-username")
			}
			var services []swarm.Service
			if tc.used {
				var service swarm.Service
				service.Spec.TaskTemplate.ContainerSpec = &swarm.ContainerSpec{Secrets: []*swarm.SecretReference{
					{SecretID: "postgres-password", SecretName: "postgres-password"},
				}}
				services = append(services, service)
			}
			loads := 1
			if tc.cleanup {
				loads++
			}
			docker.EXPECT().ListServices(gomock.Any()).Times(loads).Return(services, nil)
			docker.EXPECT().MapSecrets(gomock.Any()).Times(loads).Return(state, nil)
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{entry}}, nil)
			docker.EXPECT().RemoveSecret(gomock.Any(), "postgres-password").Times(tc.removed).Return(nil)
			result, err := s.Sync(t.Context())
			require.NoError(t, err)
			require.Equal(t, tc.removed, result.RemovedSecrets)
		})
	}
}

func TestMissingFieldRejectsEntireDocument(t *testing.T) {
	t.Parallel()
	p, client := testProvider(t)
	docker := engine.NewMockClient(gomock.NewController(t))
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_test"})
	s := syncer.NewSynchronizer(docker, contracts.WithMetrics(p, group.Provider), group.Secrets, true, p.cfg.FolderDelimiter)
	docker.EXPECT().ListServices(gomock.Any()).Return(nil, nil)
	docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{}, nil)
	entry := testEntry(testName, "username password")
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
		SecretList: []types.SecretListEntry{entry},
	}, nil)
	client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(`{"username":"synthetic"}`), nil)
	result, err := s.Sync(t.Context())
	require.Error(t, err)
	require.Zero(t, result)
}
