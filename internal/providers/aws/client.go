//go:generate mockgen -source=$GOFILE -destination=mocks_test.go -package=aws
package aws

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// Client is the subset of Secrets Manager used by the provider.
type Client interface {
	// ListSecrets returns a page of secret metadata.
	ListSecrets(
		context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options),
	) (*secretsmanager.ListSecretsOutput, error)
	// GetSecretValue reads one version of a secret.
	GetSecretValue(
		context.Context, *secretsmanager.GetSecretValueInput, ...func(*secretsmanager.Options),
	) (*secretsmanager.GetSecretValueOutput, error)
	// CreateSecret creates a new secret and its initial version.
	CreateSecret(
		context.Context, *secretsmanager.CreateSecretInput, ...func(*secretsmanager.Options),
	) (*secretsmanager.CreateSecretOutput, error)
	// DescribeSecret checks a specific source without reading the value.
	DescribeSecret(
		context.Context, *secretsmanager.DescribeSecretInput, ...func(*secretsmanager.Options),
	) (*secretsmanager.DescribeSecretOutput, error)
}

// IdentityClient confirms account ownership before orphan cleanup.
type IdentityClient interface {
	// GetCallerIdentity returns the account of the current SDK credentials.
	GetCallerIdentity(
		context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options),
	) (*sts.GetCallerIdentityOutput, error)
}
