package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"go.uber.org/mock/gomock"
)

func testExisting(t *testing.T, p *Provider, entry types.SecretListEntry, field string) *engine.ExistingSecret {
	t.Helper()
	src, err := p.metadata(entry)
	require.NoError(t, err)
	secret := p.secret(src, field, nil)
	version := engine.ExistingSecretVersion{
		ID: "parent", Name: secret.Path, Type: "secret", Managed: true,
		ExternalPath: secret.FullPath, ExternalID: secret.VersionID, Labels: secret.Labels,
	}
	return &engine.ExistingSecret{
		ID: version.ID, Path: version.Name, ExternalPath: version.ExternalPath, Managed: true,
		Versions: []engine.ExistingSecretVersion{version},
	}
}

func expectAccount(identity *MockIdentityClient, account string) {
	identity.EXPECT().GetCallerIdentity(gomock.Any(), gomock.Any()).Return(&sts.GetCallerIdentityOutput{
		Account: sdk.String(account),
	}, nil)
}

func expectMissing(client *MockClient, entry types.SecretListEntry) {
	for _, id := range []*string{entry.Name, entry.ARN} {
		client.EXPECT().DescribeSecret(gomock.Any(), &secretsmanager.DescribeSecretInput{SecretId: id}).
			Return(nil, &types.ResourceNotFoundException{})
	}
}

func TestCleanupConfirmation(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, field string
		missing     bool
	}{
		{"missing source", "", true},
		{"excluded field", "password", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			now := time.Unix(100, 0)
			p, client, identity := testProvider(t, func() time.Time { return now })
			entry := testEntry(testName, "")
			candidate := testExisting(t, p, entry, tt.field)
			cycle := func(approved bool) {
				t.Helper()
				page := &secretsmanager.ListSecretsOutput{}
				if !tt.missing {
					page.SecretList = []types.SecretListEntry{entry}
				}
				client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(page, nil)
				_, err := p.ListSecrets(t.Context())
				require.NoError(t, err)
				expectAccount(identity, testAccount)
				if tt.missing {
					expectMissing(client, entry)
				} else {
					client.EXPECT().DescribeSecret(gomock.Any(), &secretsmanager.DescribeSecretInput{SecretId: entry.Name}).
						Return(testDescribe(entry), nil)
				}
				result, err := p.FilterOrphans(t.Context(), []*engine.ExistingSecret{candidate})
				require.NoError(t, err)
				if approved {
					require.Equal(t, []*engine.ExistingSecret{candidate}, result)
				} else {
					require.Empty(t, result)
				}
			}
			cycle(false)
			now = now.Add(visibilityWindow - time.Second)
			cycle(false)
			now = now.Add(time.Second)
			cycle(true)
			approved, err := p.FilterOrphans(t.Context(), []*engine.ExistingSecret{candidate})
			require.NoError(t, err)
			require.Empty(t, approved)
		})
	}
}

func TestCleanupResets(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"restored", "deleted date", "new ARN", "restart", "access denied", "throttling", "timeout", "wrong account"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			now := time.Unix(100, 0)
			clock := func() time.Time { return now }
			p, client, identity := testProvider(t, clock)
			entry := testEntry(testName, "")
			candidate := testExisting(t, p, entry, "")
			missing := func() {
				t.Helper()
				client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{}, nil)
				_, err := p.ListSecrets(t.Context())
				require.NoError(t, err)
				expectAccount(identity, testAccount)
				expectMissing(client, entry)
				approved, err := p.FilterOrphans(t.Context(), []*engine.ExistingSecret{candidate})
				require.NoError(t, err)
				require.Empty(t, approved)
			}
			missing()
			now = now.Add(visibilityWindow)
			page := &secretsmanager.ListSecretsOutput{}
			if scenario == "restored" {
				page.SecretList = []types.SecretListEntry{entry}
			}
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(page, nil)
			_, err := p.ListSecrets(t.Context())
			require.NoError(t, err)
			if scenario == "restart" {
				p, client, identity = testProvider(t, clock)
			} else if scenario != "restored" {
				if scenario == "wrong account" {
					expectAccount(identity, "000000000000")
				} else {
					expectAccount(identity, testAccount)
					out := testDescribe(entry)
					var failure error
					switch scenario {
					case "deleted date":
						out.DeletedDate = &now
					case "new ARN":
						out.ARN = sdk.String("arn:aws:secretsmanager:eu-central-1:123456789012:secret:production/postgres-123456")
					case "access denied":
						failure = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "synthetic private data"}
					case "throttling":
						failure = &smithy.GenericAPIError{Code: "ThrottlingException"}
					case "timeout":
						failure = context.DeadlineExceeded
					}
					client.EXPECT().DescribeSecret(gomock.Any(), gomock.Any()).Return(out, failure)
				}
				approved, err := p.FilterOrphans(t.Context(), []*engine.ExistingSecret{candidate})
				require.Empty(t, approved)
				if scenario == "access denied" || scenario == "throttling" || scenario == "timeout" {
					require.Error(t, err)
					assert.NotContains(t, err.Error(), "synthetic private data")
				} else {
					require.NoError(t, err)
				}
			}
			now = now.Add(visibilityWindow)
			missing()
		})
	}
}

func TestCleanupIsAtomicOnError(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	p, client, identity := testProvider(t, func() time.Time { return now })
	first, second := testEntry(testName, ""), testEntry("production/other", "")
	candidates := []*engine.ExistingSecret{testExisting(t, p, first, ""), testExisting(t, p, second, "")}
	for i := range 2 {
		client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{}, nil)
		_, err := p.ListSecrets(t.Context())
		require.NoError(t, err)
		expectAccount(identity, testAccount)
		if i == 0 {
			expectMissing(client, first)
			expectMissing(client, second)
		} else {
			client.EXPECT().DescribeSecret(gomock.Any(), gomock.Any()).Return(nil, &types.ResourceNotFoundException{})
			client.EXPECT().DescribeSecret(gomock.Any(), gomock.Any()).Return(nil, &types.ResourceNotFoundException{})
			client.EXPECT().DescribeSecret(gomock.Any(), gomock.Any()).Return(nil, errors.New("failure"))
		}
		approved, err := p.FilterOrphans(t.Context(), candidates)
		require.Empty(t, approved)
		if i == 0 {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
		now = now.Add(visibilityWindow)
	}
}

func TestProtectForeignVersions(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		change func(*engine.ExistingSecretVersion)
	}{
		{"unmanaged", func(v *engine.ExistingSecretVersion) { v.Managed = false }},
		{"foreign account", func(v *engine.ExistingSecretVersion) { v.Labels[accountLabel] = "987654321098" }},
		{"foreign region", func(v *engine.ExistingSecretVersion) { v.Labels[regionLabel] = "eu-west-1" }},
		{"foreign scope", func(v *engine.ExistingSecretVersion) { v.Labels[scopeLabel] = "other/" }},
		{"other source", func(v *engine.ExistingSecretVersion) { v.ExternalPath = "production/other" }},
		{"missing field", func(v *engine.ExistingSecretVersion) { delete(v.Labels, fieldLabel) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, client, _ := testProvider(t, time.Now)
			entry := testEntry(testName, "")
			parent := testExisting(t, p, entry, "")
			staged := testExisting(t, p, entry, "").Versions[0]
			staged.ID, staged.Name = "staged", "postgres-old"
			tt.change(&staged)
			parent.Versions = append(parent.Versions, staged)
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{entry}}, nil)
			list, err := p.ListSecrets(t.Context())
			require.NoError(t, err)
			assert.Error(t, p.ValidateExisting(list["postgres"], parent))
			approved, err := p.FilterOrphans(t.Context(), []*engine.ExistingSecret{parent})
			require.NoError(t, err)
			require.Empty(t, approved)
		})
	}
}

func TestFailedListResetsAbsence(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"second page", "missing current", "failed expansion"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			now := time.Unix(100, 0)
			p, client, identity := testProvider(t, func() time.Time { return now })
			entry := testEntry(testName, "")
			candidate := testExisting(t, p, entry, "")
			checkAbsent := func() {
				t.Helper()
				client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(&secretsmanager.ListSecretsOutput{}, nil)
				_, err := p.ListSecrets(t.Context())
				require.NoError(t, err)
				expectAccount(identity, testAccount)
				expectMissing(client, entry)
				approved, err := p.FilterOrphans(t.Context(), []*engine.ExistingSecret{candidate})
				require.NoError(t, err)
				require.Empty(t, approved)
			}
			checkAbsent()
			now = now.Add(time.Minute)
			restored := testEntry(testName, "")
			page := &secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{restored}}
			switch scenario {
			case "second page":
				page.NextToken = sdk.String("next")
				client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(page, nil)
				client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(nil, errors.New("page failed"))
			case "missing current":
				page.SecretList[0].SecretVersionsToStages = nil
				client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(page, nil)
			case "failed expansion":
				page.SecretList = append(page.SecretList, testEntry("production/postgres-password", ""))
				page.SecretList[0] = testEntry(testName, "password")
				client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).Return(page, nil)
			}
			_, err := p.ListSecrets(t.Context())
			require.Error(t, err)
			now = now.Add(visibilityWindow)
			checkAbsent()
		})
	}
}
