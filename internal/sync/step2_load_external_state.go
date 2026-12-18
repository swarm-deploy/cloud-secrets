package sync

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/swarm-deploy/cloud-secrets/pkg/secretlabels"
)

const stepLoadExternalState = "load_external_state"

func (s *Synchronizer) loadExternalState(ctx context.Context, payload *syncPayload) error {
	externalSecrets, err := s.secretProvider.ListSecrets(ctx)
	if err != nil {
		return fmt.Errorf("list secrets in external storage: %w", err)
	}

	// Swarm compares secret names case-insensitively. Preserve the original paths for diagnostics.
	paths := make(map[string]string, len(externalSecrets))
	for _, secret := range externalSecrets {
		name := s.prepareSecretPath(secret.Path)
		path := strings.ToLower(name)
		source := cmp.Or(secret.FullPath, secret.Path)
		if previous, exists := paths[path]; exists {
			return fmt.Errorf("external secrets %q and %q map to the same Docker secret %q", previous, source, path)
		}
		paths[path] = source

		existing := payload.swarmSecretsMap[name]
		if existing == nil {
			continue
		}
		// Older secrets have no type label. Treat them as ordinary secrets.
		incoming := cmp.Or(secret.Labels[secretlabels.TypeLabel], string(secretlabels.TypeSecret))
		for _, version := range existing.Versions {
			current := cmp.Or(version.Type, string(secretlabels.TypeSecret))
			if current != incoming {
				return fmt.Errorf("cannot change Docker secret %q type from %q to %q", name, current, incoming)
			}
			// Recreating a certificate changes its path. Its version ID already includes the certificate ID.
			if incoming == string(secretlabels.TypeCertificate) {
				continue
			}
			// Legacy Vault secrets have no external path.
			if version.ExternalPath != "" && secret.FullPath != "" && version.ExternalPath != secret.FullPath {
				return fmt.Errorf("cannot change Docker secret %q external path from %q to %q",
					name, version.ExternalPath, secret.FullPath)
			}
		}
	}
	payload.externalSecrets = externalSecrets

	slog.DebugContext(ctx, "[synchronizer] secrets loaded from external storage",
		slog.Any("secrets", externalSecrets),
	)

	return nil
}
