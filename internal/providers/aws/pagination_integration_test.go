package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	"go.uber.org/mock/gomock"
)

// A partial listing must never reach the synchronizer as authoritative state.
func TestIntegrationPagination(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "empty intermediate page", true: "second page fails"}[fail], func(t *testing.T) {
			ctrl := gomock.NewController(t)
			client := NewMockClient(ctrl)
			identity := NewMockIdentityClient(ctrl)
			provider := newProviderWithClient(Config{Region: "eu-north-1", SecretPrefix: "cloud-secrets-e2e/run/", SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}, client, identity, time.Now)
			token := "next"
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, in *secretsmanager.ListSecretsInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
				require.Nil(t, in.NextToken)
				return &secretsmanager.ListSecretsOutput{NextToken: &token}, nil
			})
			client.EXPECT().ListSecrets(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, in *secretsmanager.ListSecretsInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
				require.Equal(t, token, sdkaws.ToString(in.NextToken))
				if fail {
					return nil, errors.New("synthetic page failure")
				}
				return &secretsmanager.ListSecretsOutput{SecretList: []types.SecretListEntry{{Name: sdkaws.String("cloud-secrets-e2e/run/example"), ARN: sdkaws.String("arn:aws:secretsmanager:eu-north-1:123456789012:secret:cloud-secrets-e2e/run/example-abcdef"), SecretVersionsToStages: map[string][]string{"01234567890123456789012345678901": {"AWSCURRENT"}}}}}, nil
			})
			result, err := provider.ListSecrets(context.Background())
			if fail {
				require.Error(t, err)
				require.Empty(t, result)
				return
			}
			require.NoError(t, err)
			require.Contains(t, result, "example")
		})
	}
}
