package sync

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
)

const stepCleanupOrphanedSecrets = "cleanup_orphaned_secrets"

func (s *Synchronizer) cleanupOrphanedSecrets(ctx context.Context, payload *syncPayload) error {
	removals := payload.orphanedManagedSecretRemovals(s.folderDelimiter)
	if policy, ok := s.secretProvider.(contracts.ReconciliationPolicy); ok {
		candidates := make([]*engine.ExistingSecret, 0, len(removals))
		for _, removal := range removals {
			candidates = append(candidates, removal.Secret)
		}
		approved, err := policy.FilterOrphans(ctx, candidates)
		if err != nil {
			return fmt.Errorf("verify orphaned secrets: %w", err)
		}
		removals = removals[:0]
		for _, secret := range approved {
			removals = append(removals, SecretVersionRemoval{Secret: secret, RemoveParent: true})
		}
	}
	if len(removals) == 0 {
		return nil
	}

	for _, removal := range removals {
		slog.DebugContext(ctx, "[synchronizer] cleanup orphaned secret",
			slog.String("secret.path", removal.Secret.Path),
			slog.Int("secret.versions.count", len(removal.Secret.Versions)),
		)
	}

	err := s.removeOldVersions(ctx, &payload.result, removals)
	if err != nil {
		return fmt.Errorf("cleanup orphaned secrets: %w", err)
	}

	return nil
}
