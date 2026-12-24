package sync

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/swarm-deploy/cloud-secrets/internal/engine"
)

const stepLoadSwarmState = "load_swarm_state"

func (s *Synchronizer) loadSwarmState(ctx context.Context, payload *syncPayload) error {
	services, err := s.engine.ListServices(ctx)
	if err != nil {
		return fmt.Errorf("list services: %w", err)
	}

	if inventory, ok := s.engine.(engine.InventoryClient); ok {
		payload.swarmSecretsMap, payload.reservedNames, err = inventory.SecretInventory(ctx)
	} else {
		payload.swarmSecretsMap, err = s.engine.MapSecrets(ctx)
		payload.reservedNames = nil
	}
	if err != nil {
		return fmt.Errorf("list engine secrets: %w", err)
	}

	payload.services = services

	slog.DebugContext(ctx, "[synchronizer] fetched secrets from engine", slog.Any("secrets", payload.swarmSecretsMap))

	return nil
}
