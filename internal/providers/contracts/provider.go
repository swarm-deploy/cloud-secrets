//go:generate mockgen -source=$GOFILE -destination=mocks.go -package=contracts
package contracts

import (
	"context"
	"errors"
)

var (
	// ErrInvalidCreateRequest indicates that a provider rejected create request fields.
	ErrInvalidCreateRequest = errors.New("invalid create secret request")
	// ErrSecretAlreadyExists indicates that create would replace an existing secret or key.
	ErrSecretAlreadyExists = errors.New("secret already exists")
	// ErrCreateConflict indicates that concurrent provider changes prevented a safe create.
	ErrCreateConflict = errors.New("concurrent secret creation conflict")
)

type Provider interface {
	// Definition returns provider metadata.
	Definition() ProviderDefinition
	// CreateSecret creates a new secret in the configured synchronization scope.
	CreateSecret(ctx context.Context, req CreateSecretRequest) (Secret, error)
	// ListSecrets lists secret metadata, validating grouped payloads when required by the provider.
	ListSecrets(ctx context.Context) (map[string]Secret, error)
}

type CreateSecretRequest struct {
	// Path is the provider-relative path within the synchronization scope.
	Path string
	// Value is the secret payload.
	Value []byte
	// Key is the Vault KV document key and must be empty for Cloud.ru and AWS.
	Key string
	// Description is the Cloud.ru or AWS secret description and must be empty for Vault.
	Description string
}

type Secret struct {
	// GetPayload loads this secret's value for the current synchronization.
	GetPayload func(ctx context.Context) ([]byte, error) `json:"-"`
	// VersionID is the latest external version identifier.
	VersionID string
	// Path is the provider path within the synchronization scope.
	Path string
	// FullPath is the full secret path in external storage.
	FullPath string
	// Description is the external secret description.
	Description string
	// Labels contains provider metadata to attach to the Docker secret.
	Labels map[string]string
	// WebURL points to the secret in the provider management UI and is populated only on creation.
	WebURL string
}

type ProviderDefinition struct {
	// LegacyEmptyExternalPath indicates that older versions omitted the provider path during rotation.
	LegacyEmptyExternalPath bool
	// Name is the human-readable provider name.
	Name string
	// Links contains provider navigation links.
	Links Links
}

type Links struct {
	// Doc points to provider documentation.
	Doc string
	// Manager points to the configured provider management UI.
	Manager string
}
