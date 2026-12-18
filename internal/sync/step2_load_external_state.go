package sync

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"strings"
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
		path := strings.ToLower(s.prepareSecretPath(secret.Path))
		source := cmp.Or(secret.FullPath, secret.Path)
		if previous, exists := paths[path]; exists {
			return fmt.Errorf("external secrets %q and %q map to the same Docker secret %q", previous, source, path)
		}
		paths[path] = source
	}
	payload.externalSecrets = externalSecrets

	slog.DebugContext(ctx, "[synchronizer] secrets loaded from external storage",
		slog.Any("secrets", externalSecrets),
	)

	return nil
}
