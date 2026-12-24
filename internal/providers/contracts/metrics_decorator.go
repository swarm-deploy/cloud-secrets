package contracts

import (
	"context"
	"time"

	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
)

const (
	operationCreateSecret     = "create_secret"
	operationGetSecretPayload = "get_secret_payload"
	operationListSecrets      = "list_secrets"
)

type metricsDecorator struct {
	provider Provider
	metrics  metrics.Provider
}

type decoratedPolicy struct {
	*metricsDecorator
	ReconciliationPolicy
}

// WithMetrics wraps provider calls with metrics recording.
func WithMetrics(provider Provider, metrics metrics.Provider) Provider {
	decorator := &metricsDecorator{
		provider: provider,
		metrics:  metrics,
	}
	if policy, ok := provider.(ReconciliationPolicy); ok {
		return &decoratedPolicy{decorator, policy}
	}
	return decorator
}

func (d *metricsDecorator) Definition() ProviderDefinition {
	return d.provider.Definition()
}

func (d *metricsDecorator) CreateSecret(ctx context.Context, req CreateSecretRequest) (Secret, error) {
	startedAt := time.Now()
	defer func() {
		d.metrics.RecordRequest(operationCreateSecret, time.Since(startedAt))
	}()

	return d.provider.CreateSecret(ctx, req)
}

func (d *metricsDecorator) ListSecrets(ctx context.Context) (map[string]Secret, error) {
	startedAt := time.Now()
	defer func() {
		d.metrics.RecordRequest(operationListSecrets, time.Since(startedAt))
	}()

	secrets, err := d.provider.ListSecrets(ctx)
	if err != nil {
		return nil, err
	}
	for name, secret := range secrets {
		load := secret.GetPayload
		secret.GetPayload = func(ctx context.Context) ([]byte, error) {
			start := time.Now()
			defer func() {
				d.metrics.RecordRequest(operationGetSecretPayload, time.Since(start))
			}()
			return load(ctx)
		}
		secrets[name] = secret
	}
	return secrets, nil
}
