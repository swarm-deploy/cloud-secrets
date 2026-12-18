package sync

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/swarm"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

const stepProcessSecrets = "process_secrets"

func (s *Synchronizer) processExternalSecrets(ctx context.Context, payload *syncPayload) error {
	for _, externalSecret := range payload.externalSecrets {
		err := s.processExternalSecret(ctx, payload, externalSecret)
		if err != nil {
			return err
		}
	}

	if !payload.hasPendingChanges() {
		slog.DebugContext(ctx, "[synchronizer] no updated secrets")
	}

	return nil
}

func (s *Synchronizer) processExternalSecret(
	ctx context.Context,
	payload *syncPayload,
	externalSecret contracts.Secret,
) error {
	fixedSecretPath := s.prepareSecretPath(externalSecret.Path)

	swarmSecret, alreadyExists := payload.swarmSecretsMap[fixedSecretPath]
	if !alreadyExists {
		return s.createMissingSecret(ctx, &payload.result, externalSecret, fixedSecretPath)
	}

	// A newer temporary version may be left behind by an interrupted rotation.
	if slices.ContainsFunc(swarmSecret.Versions, func(v engine.ExistingSecretVersion) bool {
		return v.ID == swarmSecret.ID && v.ExternalID == externalSecret.VersionID
	}) {
		s.enqueueSameVersionServices(
			payload.pendingServiceUpdates,
			&payload.pendingServiceUpdateOrder,
			payload.services,
			swarmSecret,
		)

		if swarmSecret.Managed && len(swarmSecret.Versions) > 1 {
			payload.pendingVersionRemovals = append(payload.pendingVersionRemovals, SecretVersionRemoval{
				Secret: swarmSecret,
			})
		}

		payload.result.Skipped++

		return nil
	}

	return s.createUpdatedSecretVersion(ctx, payload, externalSecret, swarmSecret)
}

func (s *Synchronizer) createMissingSecret(
	ctx context.Context,
	result *Result,
	externalSecret contracts.Secret,
	fixedSecretPath string,
) error {
	payload, err := s.secretProvider.GetSecretPayload(ctx, externalSecret.Path)
	if err != nil {
		return fmt.Errorf("get payload of secret %q: %w", externalSecret.Path, err)
	}

	err = s.engine.CreateSecret(ctx, engine.CreatingSecret{
		Labels:            externalSecret.Labels,
		Path:              fixedSecretPath,
		Value:             payload,
		Description:       externalSecret.Description,
		ExternalPath:      externalSecret.FullPath,
		ExternalVersionID: externalSecret.VersionID,
	})
	if err != nil {
		return fmt.Errorf("create secret %q: %w", fixedSecretPath, err)
	}

	result.Created++
	s.metrics.IncCreated()

	return nil
}

func (s *Synchronizer) createUpdatedSecretVersion(
	ctx context.Context,
	payload *syncPayload,
	externalSecret contracts.Secret,
	swarmSecret *engine.ExistingSecret,
) error {
	secretPayload, err := s.getUpdatedSecretPayload(ctx, externalSecret)
	if err != nil {
		return err
	}

	var target engine.CreatedSecretVersion
	obsolete := *swarmSecret
	staged := slices.IndexFunc(swarmSecret.Versions, func(v engine.ExistingSecretVersion) bool {
		return v.Managed && v.ID != swarmSecret.ID &&
			v.ExternalPath == externalSecret.FullPath && v.ExternalID == externalSecret.VersionID
	})
	if staged >= 0 {
		// Resume with the actual Docker name, which may be a generated UUID.
		version := swarmSecret.Versions[staged]
		target = engine.CreatedSecretVersion{ID: version.ID, Name: version.Name}
		obsolete.Versions = slices.Delete(slices.Clone(swarmSecret.Versions), staged, staged+1)
	} else {
		source := *swarmSecret
		source.ExternalPath = externalSecret.FullPath
		target, err = s.engine.CreateSecretVersion(ctx, source, secretPayload)
		if err != nil {
			return fmt.Errorf("create secret version: %w", err)
		}
	}

	payload.pendingVersionRemovals = append(payload.pendingVersionRemovals, SecretVersionRemoval{
		Secret:       &obsolete,
		RemoveParent: true,
	})

	s.enqueueUpdatedServices(
		payload.pendingServiceUpdates,
		&payload.pendingServiceUpdateOrder,
		payload.services,
		swarmSecret,
		target,
	)
	payload.pendingSecretRestores = append(payload.pendingSecretRestores, UpdatedSecret{
		Labels:       externalSecret.Labels,
		Path:         swarmSecret.Path,
		Value:        secretPayload.Value,
		Description:  externalSecret.Description,
		ExternalPath: externalSecret.FullPath,
		ExternalID:   externalSecret.VersionID,
	})

	payload.result.Updated++
	s.metrics.IncUpdated()

	return nil
}

func (s *Synchronizer) getUpdatedSecretPayload(
	ctx context.Context,
	externalSecret contracts.Secret,
) (engine.CreatingSecretVersion, error) {
	payload, err := s.secretProvider.GetSecretPayload(ctx, externalSecret.Path)
	if err != nil {
		return engine.CreatingSecretVersion{}, fmt.Errorf("get payload of secret %q: %w", externalSecret.Path, err)
	}

	return engine.CreatingSecretVersion{
		Labels:      externalSecret.Labels,
		Path:        secretname.Generate(externalSecret.Path, s.folderDelimiter, externalSecret.VersionID),
		Description: externalSecret.Description,
		ExternalID:  externalSecret.VersionID,
		Value:       payload,
	}, nil
}

func (s *Synchronizer) enqueueSameVersionServices(
	pendingServiceUpdates map[string]*ServiceTask,
	pendingServiceUpdateOrder *[]*ServiceTask,
	services []swarm.Service,
	swarmSecret *engine.ExistingSecret,
) {
	for _, service := range services {
		for _, ref := range service.Spec.TaskTemplate.ContainerSpec.Secrets {
			if !secretReferenceUsesManagedSecret(ref, swarmSecret) || ref.SecretID == swarmSecret.ID {
				continue
			}

			task, ok := pendingServiceUpdates[service.ID]
			if !ok {
				task = &ServiceTask{
					Service: service,
					Secrets: make(map[string]updatingServiceSecret),
				}

				pendingServiceUpdates[service.ID] = task
				*pendingServiceUpdateOrder = append(*pendingServiceUpdateOrder, task)
			}

			task.Secrets[ref.SecretID] = updatingServiceSecret{
				Name: swarmSecret.Path,
				ID:   swarmSecret.ID,
			}
		}
	}
}

func (s *Synchronizer) enqueueUpdatedServices(
	pendingServiceUpdates map[string]*ServiceTask,
	pendingServiceUpdateOrder *[]*ServiceTask,
	services []swarm.Service,
	swarmSecret *engine.ExistingSecret,
	secret engine.CreatedSecretVersion,
) {
	for _, service := range services {
		task := pendingServiceUpdates[service.ID]
		for _, ref := range service.Spec.TaskTemplate.ContainerSpec.Secrets {
			if ref.SecretID == secret.ID || !secretReferenceUsesManagedSecret(ref, swarmSecret) {
				continue
			}

			if task == nil {
				task = &ServiceTask{
					Service: service,
					Secrets: make(map[string]updatingServiceSecret),
				}

				pendingServiceUpdates[service.ID] = task
				*pendingServiceUpdateOrder = append(*pendingServiceUpdateOrder, task)
			}

			task.Secrets[ref.SecretID] = updatingServiceSecret{
				Name: secret.Name,
				ID:   secret.ID,
			}
		}
	}
}

func secretReferenceUsesManagedSecret(ref *swarm.SecretReference, secret *engine.ExistingSecret) bool {
	if secretReferenceUsesManagedSecretPath(ref, secret.Path) {
		return true
	}

	for _, version := range secret.Versions {
		if ref.SecretID == version.ID {
			return true
		}
	}

	return false
}

func secretReferenceUsesManagedSecretPath(ref *swarm.SecretReference, path string) bool {
	return ref.SecretName == path
}

func (s *Synchronizer) prepareSecretPath(path string) string {
	return strings.ReplaceAll(path, "/", string(s.folderDelimiter))
}
