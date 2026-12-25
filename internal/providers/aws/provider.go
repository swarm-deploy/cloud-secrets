// Package aws synchronizes AWS Secrets Manager secrets with Docker Swarm.
package aws

import (
	"context"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

type sourceID struct {
	arn     string
	version string
}

// Provider reads metadata on each list. Only metadata survives across lists.
type Provider struct {
	cfg    Config
	client Client

	listMu sync.Mutex
	fields map[sourceID][]string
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
		return nil, fmt.Errorf("load AWS configuration: %w", err)
	}
	return newProviderWithClient(cfg, secretsmanager.NewFromConfig(sdk)), nil
}

func newProviderWithClient(cfg Config, client Client) *Provider {
	return &Provider{cfg: cfg, client: client}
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
