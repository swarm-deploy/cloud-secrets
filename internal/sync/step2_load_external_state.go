package sync

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"

	secretlabels "github.com/swarm-deploy/cloud-secrets/pkg/secret-labels"
)

const stepLoadExternalState = "load_external_state"

func (s *Synchronizer) loadExternalState(ctx context.Context, payload *syncPayload) error {
	externalSecrets, err := s.secretProvider.ListSecrets(ctx)
	if err != nil {
		return fmt.Errorf("list secrets in external storage: %w", err)
	}

	// Swarm compares secret names case-insensitively. Preserve the original paths for diagnostics.
	policy, checkOwnership := s.secretProvider.(contracts.ReconciliationPolicy)
	payload.reservePhysicalNames()
	paths := make(map[string]string, len(externalSecrets))
	for _, secret := range externalSecrets {
		name := s.prepareSecretPath(secret.LogicalPath())
		path := strings.ToLower(name)
		source := cmp.Or(secret.FullPath, secret.Path)
		if previous, exists := paths[path]; exists {
			return fmt.Errorf("external secrets %q and %q map to the same Docker secret %q", previous, source, path)
		}
		paths[path] = source

		existing := payload.swarmSecretsMap[name]
		if existing == nil {
			if _, occupied := payload.reservedNames[path]; occupied {
				return fmt.Errorf("name %q is already occupied by another physical Docker secret", name)
			}
			continue
		}
		if checkOwnership {
			if err = policy.ValidateExisting(secret, existing); err != nil {
				return fmt.Errorf("validate ownership of Docker secret %q: %w", name, err)
			}
		}
		// Older secrets have no type label. Treat them as ordinary secrets.
		incoming := cmp.Or(secret.Labels[secretlabels.TypeLabel], string(secretlabels.TypeSecret))
		for _, version := range existing.Versions {
			current := cmp.Or(version.Type, string(secretlabels.TypeSecret))
			if current != incoming {
				return fmt.Errorf("cannot change Docker secret %q type from %q to %q", name, current, incoming)
			}
		}
	}
	for name := range paths {
		payload.reservedNames[name] = struct{}{}
	}
	payload.externalSecrets = externalSecrets

	slog.DebugContext(ctx, "[synchronizer] secrets loaded from external storage",
		slog.Any("secrets", externalSecrets),
	)

	return nil
}

func (payload *syncPayload) reservePhysicalNames() {
	if payload.reservedNames == nil {
		payload.reservedNames = make(map[string]struct{})
		for name, group := range payload.swarmSecretsMap {
			payload.reservedNames[strings.ToLower(name)] = struct{}{}
			for _, version := range group.Versions {
				payload.reservedNames[strings.ToLower(version.Name)] = struct{}{}
			}
		}
	}
}
