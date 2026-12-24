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
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	syncer "github.com/swarm-deploy/cloud-secrets/internal/sync"
	"go.uber.org/mock/gomock"
)

func TestIntegrationSharedDocumentReads(t *testing.T) {
	ctrl := gomock.NewController(t)
	client := NewMockClient(ctrl)
	identity := NewMockIdentityClient(ctrl)
	provider := newProviderWithClient(Config{Region: "eu-north-1", SecretPrefix: "cloud-secrets-e2e/run/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}, client, identity, time.Now)
	ctx := context.Background()
	name := "cloud-secrets-e2e/run/postgres"
	arn := "arn:aws:secretsmanager:eu-north-1:123456789012:secret:" + name + "-abcdef"
	version := "01234567890123456789012345678901"
	tag := "username password"
	reads := 0
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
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
	provider := newProviderWithClient(Config{Region: "eu-north-1", SecretPrefix: "cloud-secrets-e2e/run/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}, client, NewMockIdentityClient(ctrl), time.Now)
	ctx := context.Background()
	name := "cloud-secrets-e2e/run/postgres"
	arn := "arn:aws:secretsmanager:eu-north-1:123456789012:secret:" + name + "-abcdef"
	version := "01234567890123456789012345678901"
	reads := 0
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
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
	provider := newProviderWithClient(Config{Region: "eu-north-1", SecretPrefix: "cloud-secrets-e2e/run/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}, client, NewMockIdentityClient(ctrl), time.Now)
	docker := engine.NewMockClient(ctrl)
	ctx := context.Background()
	name := "cloud-secrets-e2e/run/postgres"
	arn := "arn:aws:secretsmanager:eu-north-1:123456789012:secret:" + name + "-abcdef"
	version := "01234567890123456789012345678901"
	tag := "username password"
	reads := 0
	state := map[string]*engine.ExistingSecret{}
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).AnyTimes().DoAndReturn(func(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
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
		v := engine.ExistingSecretVersion{ID: spec.Path, Name: spec.Path, ExternalPath: spec.ExternalPath, ExternalID: spec.ExternalVersionID, Managed: true, Labels: spec.Labels, Type: "secret"}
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
