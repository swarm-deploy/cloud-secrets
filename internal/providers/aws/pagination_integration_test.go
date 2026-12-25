package aws

import (
	"context"
	"testing"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// A partial listing must never reach the synchronizer as authoritative state.
func TestIntegrationPagination(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"empty intermediate page", nil},
		{"later page fails", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			provider, client := testProvider(t)
			page := func(token *string) *gomock.Call {
				return client.EXPECT().ListSecrets(gomock.Any(), &secretsmanager.ListSecretsInput{
					Filters:   []types.Filter{{Key: types.FilterNameStringTypeName, Values: []string{"production/"}}},
					NextToken: token,
				}, gomock.Any())
			}
			gomock.InOrder(
				page(nil).Return(&secretsmanager.ListSecretsOutput{
					SecretList: []types.SecretListEntry{testEntry(testName, "")},
					NextToken:  sdkaws.String("second"),
				}, nil),
				page(sdkaws.String("second")).Return(&secretsmanager.ListSecretsOutput{
					NextToken: sdkaws.String("third"),
				}, nil),
				page(sdkaws.String("third")).Return(&secretsmanager.ListSecretsOutput{
					SecretList: []types.SecretListEntry{testEntry("production/redis", "")},
				}, tc.err),
			)
			result, err := provider.ListSecrets(t.Context())
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
				require.Nil(t, result)
				return
			}
			require.NoError(t, err)
			require.Len(t, result, 2)
			require.Contains(t, result, "postgres")
			require.Contains(t, result, "redis")
		})
	}
}
