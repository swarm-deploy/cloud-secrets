package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	cloudsync "github.com/swarm-deploy/cloud-secrets/internal/sync"
	"go.uber.org/mock/gomock"
)

func createPending(t *testing.T, p *Provider, client *MockClient, entry types.SecretListEntry) {
	t.Helper()
	client.EXPECT().CreateSecret(gomock.Any(), gomock.Any()).Return(&secretsmanager.CreateSecretOutput{
		ARN: entry.ARN, Name: entry.Name, VersionId: sdk.String(testVersion),
	}, nil)
	_, err := p.CreateSecret(t.Context(), contracts.CreateSecretRequest{Path: "postgres", Value: []byte("synthetic")})
	require.NoError(t, err)
}

func TestPendingCreate(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"missing", "stale ARN", "access denied", "not visible", "read failed", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			now := time.Unix(100, 0)
			p, client, _ := testProvider(t, func() time.Time { return now })
			entry := testEntry(testName, "")
			createPending(t, p, client, entry)
			page := &secretsmanager.ListSecretsOutput{}
			if scenario == "stale ARN" {
				old := entry
				old.ARN = sdk.String("arn:aws:secretsmanager:eu-central-1:123456789012:secret:production/postgres-oldARN")
				page.SecretList = []types.SecretListEntry{old}
			}
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(page, nil)
			if scenario == "expired" {
				now = now.Add(visibilityWindow)
				list, err := p.ListSecrets(t.Context())
				require.NoError(t, err)
				assert.Empty(t, list)
				assert.Empty(t, p.pending)
				return
			}
			var describeErr error
			switch scenario {
			case "access denied":
				describeErr = errors.New("synthetic private data")
			case "not visible":
				describeErr = &types.ResourceNotFoundException{}
			}
			client.EXPECT().DescribeSecret(gomock.Any(), &secretsmanager.DescribeSecretInput{SecretId: entry.ARN}).
				Return(testDescribe(entry), describeErr)
			list, err := p.ListSecrets(t.Context())
			if describeErr != nil {
				require.ErrorContains(t, err, "retry Sync")
				assert.NotContains(t, err.Error(), "synthetic private data")
				assert.Nil(t, list)
			} else {
				require.NoError(t, err)
				assert.Equal(t, "abcdef", list["postgres"].Labels[suffixLabel])
				var getErr error
				if scenario == "read failed" {
					getErr = &types.ResourceNotFoundException{}
				}
				client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(entry, "synthetic"), getErr)
				_, err = list["postgres"].GetPayload(t.Context())
				if getErr != nil {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
			}
			require.Len(t, p.pending, 1)
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
				SecretList: []types.SecretListEntry{entry},
			}, nil)
			list, err = p.ListSecrets(t.Context())
			require.NoError(t, err)
			if scenario == "missing" || scenario == "stale ARN" {
				// An already synchronized parent needs no second payload read.
				assert.Empty(t, p.pending)
			} else {
				require.Len(t, p.pending, 1)
				client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(entry, "synthetic"), nil)
				_, err = list["postgres"].GetPayload(t.Context())
				require.NoError(t, err)
				assert.Empty(t, p.pending)
			}
		})
	}
}

func TestCreateDuringList(t *testing.T) {
	t.Parallel()
	p, client, _ := testProvider(t, time.Now)
	entry := testEntry(testName, "")
	start, release := make(chan struct{}), make(chan struct{})
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).DoAndReturn(
		func(ctx context.Context, _ *secretsmanager.ListSecretsInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
			close(start)
			select {
			case <-release:
				return &secretsmanager.ListSecretsOutput{}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
	done := make(chan error, 1)
	go func() {
		_, err := p.ListSecrets(t.Context())
		done <- err
	}()
	<-start
	createPending(t, p, client, entry)
	close(release)
	require.NoError(t, <-done)
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{}, nil)
	client.EXPECT().DescribeSecret(gomock.Any(), &secretsmanager.DescribeSecretInput{SecretId: entry.ARN}).
		Return(testDescribe(entry), nil)
	list, err := p.ListSecrets(t.Context())
	require.NoError(t, err)
	require.Contains(t, list, "postgres")
}

func TestSyncReplacementWithSameVersion(t *testing.T) {
	t.Parallel()
	p, client, _ := testProvider(t, time.Now)
	docker := engine.NewMockClient(gomock.NewController(t))
	entry := testEntry(testName, "")
	parent := testExisting(t, p, entry, "")
	entry.ARN = sdk.String("arn:aws:secretsmanager:eu-central-1:123456789012:secret:production/postgres-newARN")
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_test"})
	s := cloudsync.NewSynchronizer(docker, contracts.WithMetrics(p, group.Provider), group.Secrets, false, p.cfg.FolderDelimiter)
	docker.EXPECT().ListServices(gomock.Any()).Return(nil, nil)
	docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{parent.Path: parent}, nil)
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
		SecretList: []types.SecretListEntry{entry},
	}, nil)
	client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(entry, "synthetic"), nil)
	docker.EXPECT().CreateSecretVersion(gomock.Any(), *parent, gomock.Any()).Return(engine.CreatedSecretVersion{ID: "temp", Name: "temp"}, nil)
	docker.EXPECT().RemoveSecret(gomock.Any(), parent.ID).Return(nil)
	docker.EXPECT().CreateSecret(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, spec engine.CreatingSecret) error {
		assert.Equal(t, "newARN", spec.Labels[suffixLabel])
		assert.Equal(t, "postgres", spec.Path)
		return nil
	})
	result, err := s.Sync(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, result.Updated)
}

func TestInvalidJSONStopsSyncBeforeWrites(t *testing.T) {
	t.Parallel()
	p, client, _ := testProvider(t, time.Now)
	docker := engine.NewMockClient(gomock.NewController(t))
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_test"})
	s := cloudsync.NewSynchronizer(docker, contracts.WithMetrics(p, group.Provider), group.Secrets, true, p.cfg.FolderDelimiter)
	docker.EXPECT().ListServices(gomock.Any()).Return(nil, nil)
	docker.EXPECT().MapSecrets(gomock.Any()).Return(map[string]*engine.ExistingSecret{}, nil)
	entry := testEntry(testName, "username password")
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
		SecretList: []types.SecretListEntry{entry},
	}, nil)
	client.EXPECT().GetSecretValue(gomock.Any(), gomock.Any()).Return(testGet(entry, `{"username":"synthetic"}`), nil)
	result, err := s.Sync(t.Context())
	require.Error(t, err)
	assert.Zero(t, result)
}

func TestPendingDoesNotOverwriteConflictingCurrentVersion(t *testing.T) {
	t.Parallel()
	p, client, _ := testProvider(t, time.Now)
	entry := testEntry(testName, "")
	createPending(t, p, client, entry)
	listed := entry
	listed.SecretVersionsToStages = map[string][]string{"31234567890123456789012345678901": {current}}
	described := testDescribe(entry)
	described.VersionIdsToStages = map[string][]string{"21234567890123456789012345678901": {current}}
	client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{
		SecretList: []types.SecretListEntry{listed},
	}, nil)
	client.EXPECT().DescribeSecret(gomock.Any(), &secretsmanager.DescribeSecretInput{SecretId: entry.ARN}).
		Return(described, nil)
	list, err := p.ListSecrets(t.Context())
	require.ErrorContains(t, err, "retry Sync")
	assert.Nil(t, list)
	assert.Len(t, p.pending, 1)
}
