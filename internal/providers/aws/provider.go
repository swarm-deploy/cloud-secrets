// Package aws synchronizes AWS Secrets Manager secrets with Docker Swarm.
package aws

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

const visibilityWindow = 5 * time.Minute

type sourceID struct {
	arn     string
	version string
}

type pendingCreate struct {
	sourceID
	expires     time.Time
	readVersion string
}

// Only identity and selection are needed to verify orphan candidates.
type listedSource struct {
	sourceID
	selection
}

// Provider reads metadata on each list. Only metadata survives across lists.
type Provider struct {
	cfg      Config
	client   Client
	identity IdentityClient
	now      func() time.Time

	listMu       sync.Mutex
	mu           sync.Mutex
	pending      map[string]pendingCreate
	fields       map[sourceID][]string
	observations map[orphanKey]observation
	listed       map[string]listedSource
}

// NewProvider uses the standard AWS SDK credential chain.
func NewProvider(ctx context.Context, cfg Config) (*Provider, error) {
	if cfg.FolderDelimiter == "" {
		cfg.FolderDelimiter = secretname.FolderDelimiterDash
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	sdk, err := config.LoadDefaultConfig(ctx, config.WithRegion(cfg.Region))
	if err != nil {
		return nil, safeError("load AWS configuration", err)
	}
	return newProviderWithClient(cfg, secretsmanager.NewFromConfig(sdk), sts.NewFromConfig(sdk), time.Now), nil
}

func newProviderWithClient(cfg Config, client Client, identity IdentityClient, now func() time.Time) *Provider {
	return &Provider{
		cfg: cfg, client: client, identity: identity, now: now,
		pending:      make(map[string]pendingCreate),
		fields:       make(map[sourceID][]string),
		observations: make(map[orphanKey]observation),
	}
}

// Definition returns links for the configured region.
func (p *Provider) Definition() contracts.ProviderDefinition {
	return contracts.ProviderDefinition{
		Name: "AWS Secrets Manager",
		Links: contracts.Links{
			Doc:     "https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html",
			Manager: "https://console.aws.amazon.com/secretsmanager/listsecrets?region=" + p.cfg.Region,
		},
	}
}

// AWS error messages can include ARNs, credential paths and request data.
// Preserve cancellation and known service error codes without logging the response.
func safeError(operation string, err error) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", operation, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", operation, context.DeadlineExceeded)
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch code := apiErr.ErrorCode(); code {
		case "AccessDenied", "AccessDeniedException", "ResourceNotFoundException", "InvalidRequestException",
			"InvalidParameterException", "Throttling", "ThrottlingException", "TooManyRequestsException",
			"InvalidNextTokenException", "DecryptionFailure", "EncryptionFailure", "InternalServiceError",
			"UnrecognizedClientException", "ExpiredTokenException", "LimitExceededException":
			return fmt.Errorf("%s: %s", operation, code)
		}
	}
	return fmt.Errorf("%s: AWS request failed", operation)
}
