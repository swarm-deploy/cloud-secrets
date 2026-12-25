//go:generate mockgen -source=$GOFILE -destination=mocks.go -package=engine
package engine

import (
	"context"
	"time"

	"github.com/moby/moby/api/types/swarm"
)

type Client interface {
	// CreateSecretVersion creates a new version of an existing logical secret.
	CreateSecretVersion(
		ctx context.Context,
		secret ExistingSecret,
		version CreatingSecretVersion,
	) (CreatedSecretVersion, error)
	// UpdateService updates a Swarm service specification.
	UpdateService(ctx context.Context, service swarm.Service) error

	// RemoveSecret removes a Swarm secret by ID.
	// Throws SecretNotFoundError
	RemoveSecret(ctx context.Context, id string) error
	// CreateSecret creates a logical Swarm secret.
	CreateSecret(ctx context.Context, spec CreatingSecret) error
	// MapSecrets indexes secrets by lowercase logical path and preserves the Docker name in Path.
	MapSecrets(ctx context.Context) (map[string]*ExistingSecret, error)
	// ListServices loads all Swarm services.
	ListServices(ctx context.Context) ([]swarm.Service, error)
}

type CreatingSecret struct {
	// Labels contains provider metadata; internal reconciliation labels take precedence.
	Labels map[string]string
	// Path is the logical Docker secret name.
	Path string
	// Value is the secret payload.
	Value []byte
	// Description is the external secret description.
	Description string
	// ExternalPath identifies the secret in its provider.
	ExternalPath string
	// ExternalVersionID identifies the synchronized provider version.
	ExternalVersionID string
}

type CreatingSecretVersion struct {
	// Labels contains provider metadata; internal reconciliation labels take precedence.
	Labels map[string]string
	// Path is the temporary versioned Docker secret name.
	Path string
	// Description is the external secret description.
	Description string
	// ExternalID identifies the synchronized provider version.
	ExternalID string
	// Value is the secret payload.
	Value []byte
}

type CreatedSecretVersion struct {
	ID   string
	Name string
}

type ExistingSecret struct {
	ID string

	Path         string
	ExternalPath string

	Managed bool

	Versions []ExistingSecretVersion

	latestVersion ExistingSecretVersion
}

type ExistingSecretVersion struct {
	// Type identifies the payload kind recorded on this Docker secret.
	Type string
	// ID identifies the Docker secret.
	ID string
	// Name is the actual Docker name, including any generated version suffix.
	Name string
	// LogicalPath preserves the target name, including its case, during rotation.
	LogicalPath string
	// ExternalPath identifies the provider object for this version.
	ExternalPath string
	// Managed indicates that cloud-secrets created this version.
	Managed bool
	// ExternalID identifies the synchronized provider version.
	ExternalID string

	updatedAt time.Time
}
