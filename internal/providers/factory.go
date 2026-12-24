package providers

import (
	"context"
	"fmt"

	"github.com/swarm-deploy/cloud-secrets/internal/config"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/aws"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/vault"
)

func Create(
	ctx context.Context,
	cfg config.Config,
	providerMetrics metrics.Provider,
) (contracts.Provider, error) {
	var provider contracts.Provider

	switch cfg.CloudSecrets.Provider {
	case config.ProviderNameAWS:
		p, err := aws.NewProvider(ctx, *cfg.AWS)
		if err != nil {
			return nil, err
		}
		provider = p
	case config.ProviderNameCloudRU:
		p, err := cloudru.NewProvider(ctx, *cfg.CloudRu)
		if err != nil {
			return nil, err
		}

		provider = p
	case config.ProviderNameVault:
		p, err := vault.NewProvider(ctx, *cfg.Vault)
		if err != nil {
			return nil, err
		}

		provider = p
	default:
		return nil, fmt.Errorf(
			"unsupported secrets provider %q, supported values: %q, %q, %q",
			cfg.CloudSecrets.Provider,
			config.ProviderNameCloudRU,
			config.ProviderNameVault,
			config.ProviderNameAWS,
		)
	}

	return contracts.WithMetrics(provider, providerMetrics), nil
}
