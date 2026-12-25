package config

import (
	"fmt"

	"github.com/caarlos0/env/v11"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/aws"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/vault"
)

// ProviderName defines available external secrets backends.
type ProviderName string

const (
	// ProviderNameAWS selects AWS Secrets Manager.
	ProviderNameAWS ProviderName = "aws"
	// ProviderNameCloudRU selects Cloud.ru Secret Manager backend.
	ProviderNameCloudRU ProviderName = "cloudru"
	// ProviderNameVault selects HashiCorp Vault backend.
	ProviderNameVault ProviderName = "vault"
)

func (t *ProviderName) UnmarshalText(text []byte) error {
	typ := ProviderName(text)
	if err := typ.Validate(); err != nil {
		return err
	}

	*t = typ

	return nil
}

func (t ProviderName) Validate() error {
	switch t {
	case ProviderNameAWS, ProviderNameCloudRU, ProviderNameVault:
		return nil
	default:
		return fmt.Errorf(
			"unsupported CS_PROVIDER=%q, supported values: %q, %q, %q",
			t,
			ProviderNameCloudRU,
			ProviderNameVault,
			ProviderNameAWS,
		)
	}
}

func loadProviderConfig(cfg *Config) error {
	switch cfg.CloudSecrets.Provider {
	case ProviderNameAWS:
		cfg.AWS = &aws.Config{FolderDelimiter: cfg.CloudSecrets.SecretNameFolderDelimiter}
		if err := env.ParseWithOptions(cfg.AWS, env.Options{Prefix: "AWS_"}); err != nil {
			return fmt.Errorf("parse AWS config: %w", err)
		}
		return cfg.AWS.Validate()
	case ProviderNameCloudRU:
		return loadProviderCloudruConfig(cfg)
	case ProviderNameVault:
		return loadProviderVaultConfig(cfg)
	default:
		return fmt.Errorf(
			"unsupported CS_PROVIDER=%q, supported values: %q, %q, %q",
			cfg.CloudSecrets.Provider,
			ProviderNameCloudRU,
			ProviderNameVault,
			ProviderNameAWS,
		)
	}
}

func loadProviderCloudruConfig(cfg *Config) error {
	providerConfig := cloudru.Config{}

	if err := env.ParseWithOptions(&providerConfig, env.Options{
		Prefix: "CLOUDRU_",
	}); err != nil {
		return fmt.Errorf("parse cloudru config: %w", err)
	}
	cfg.CloudRu = &providerConfig

	if err := cfg.CloudRu.Validate(); err != nil {
		return fmt.Errorf("validate cloudru config: %w", err)
	}

	return nil
}

func loadProviderVaultConfig(cfg *Config) error {
	providerConfig := vault.Config{}

	if err := env.ParseWithOptions(&providerConfig, env.Options{
		Prefix: "VAULT_",
	}); err != nil {
		return fmt.Errorf("parse vault config: %w", err)
	}
	cfg.Vault = &providerConfig

	if err := cfg.Vault.Validate(); err != nil {
		return fmt.Errorf("validate vault config: %w", err)
	}

	return nil
}
