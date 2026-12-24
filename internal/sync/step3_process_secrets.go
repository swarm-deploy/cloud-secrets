package sync

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/google/uuid"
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
	swarmSecret := payload.swarmSecretsMap[strings.ToLower(fixedSecretPath)]
	if isCurrent(swarmSecret, fixedSecretPath, externalSecret.VersionID) {
		payload.enqueueServiceUpdates(swarmSecret, engine.CreatedSecretVersion{ID: swarmSecret.ID, Name: swarmSecret.Path})

		if swarmSecret.Managed && len(swarmSecret.Versions) > 1 {
			payload.pendingVersionRemovals = append(payload.pendingVersionRemovals, SecretVersionRemoval{
				Secret: swarmSecret,
			})
		}

		payload.result.Skipped++

		return nil
	}

	value, err := externalSecret.GetPayload(ctx)
	if err != nil {
		return fmt.Errorf("get payload of secret %q: %w", externalSecret.Path, err)
	}
	if swarmSecret == nil {
		return s.createMissingSecret(ctx, &payload.result, externalSecret, fixedSecretPath, value)
	}
	return s.createUpdatedSecretVersion(ctx, payload, externalSecret, swarmSecret, fixedSecretPath, value)
}

func isCurrent(existing *engine.ExistingSecret, name, versionID string) bool {
	// A tag can select a differently cased JSON key without changing the document version.
	if existing == nil || existing.Path != name {
		return false
	}
	return slices.ContainsFunc(existing.Versions, func(v engine.ExistingSecretVersion) bool {
		return v.ID == existing.ID && v.ExternalID == versionID
	})
}

func (s *Synchronizer) createMissingSecret(
	ctx context.Context,
	result *Result,
	externalSecret contracts.Secret,
	fixedSecretPath string,
	value []byte,
) error {
	err := s.engine.CreateSecret(ctx, engine.CreatingSecret{
		Labels:            externalSecret.Labels,
		Path:              fixedSecretPath,
		Value:             value,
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
	fixedSecretPath string,
	value []byte,
) error {
	secretPayload := s.updatedSecretVersion(externalSecret, value)
	var err error
	var target engine.CreatedSecretVersion
	obsolete := *swarmSecret
	staged := s.stagedVersionIndex(swarmSecret, externalSecret, fixedSecretPath)
	if staged >= 0 {
		// Resume with the actual Docker name, which may be a generated UUID.
		version := swarmSecret.Versions[staged]
		target = engine.CreatedSecretVersion{ID: version.ID, Name: version.Name}
		obsolete.Versions = slices.Delete(slices.Clone(swarmSecret.Versions), staged, staged+1)
	} else {
		// A temporary secret for the previous key may still occupy the same name in Swarm.
		if slices.ContainsFunc(swarmSecret.Versions, func(v engine.ExistingSecretVersion) bool {
			return v.Name != secretPayload.Path && strings.EqualFold(v.Name, secretPayload.Path)
		}) {
			secretPayload.Path = uuid.NewString()
		}
		source := *swarmSecret
		source.Path = fixedSecretPath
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

	payload.enqueueServiceUpdates(swarmSecret, target)
	payload.pendingSecretRestores = append(payload.pendingSecretRestores, UpdatedSecret{
		Labels:       externalSecret.Labels,
		Path:         fixedSecretPath,
		Value:        secretPayload.Value,
		Description:  externalSecret.Description,
		ExternalPath: externalSecret.FullPath,
		ExternalID:   externalSecret.VersionID,
	})

	payload.result.Updated++
	s.metrics.IncUpdated()

	return nil
}

func (s *Synchronizer) stagedVersionIndex(
	parent *engine.ExistingSecret, secret contracts.Secret, name string,
) int {
	return slices.IndexFunc(parent.Versions, func(v engine.ExistingSecretVersion) bool {
		if !v.Managed || v.ID == parent.ID || v.LogicalPath != name || v.ExternalID != secret.VersionID {
			return false
		}
		if v.ExternalPath == secret.FullPath {
			return true
		}
		// Before the upgrade, Vault omitted the path on both the parent and its temporary version.
		return v.ExternalPath == "" && parent.ExternalPath == "" && s.secretProvider.Definition().LegacyEmptyExternalPath
	})
}

func (s *Synchronizer) updatedSecretVersion(
	externalSecret contracts.Secret, value []byte,
) engine.CreatingSecretVersion {
	return engine.CreatingSecretVersion{
		Labels:      externalSecret.Labels,
		Path:        secretname.Generate(externalSecret.Path, s.folderDelimiter, externalSecret.VersionID),
		Description: externalSecret.Description,
		ExternalID:  externalSecret.VersionID,
		Value:       value,
	}
}

func (p *syncPayload) enqueueServiceUpdates(secret *engine.ExistingSecret, target engine.CreatedSecretVersion) {
	for _, service := range p.services {
		if service.Spec.TaskTemplate.ContainerSpec == nil {
			continue
		}
		task := p.pendingServiceUpdates[service.ID]
		for _, ref := range service.Spec.TaskTemplate.ContainerSpec.Secrets {
			if ref.SecretID == target.ID || !secretReferenceUsesManagedSecret(ref, secret) {
				continue
			}

			if task == nil {
				task = &ServiceTask{Service: service, Secrets: make(map[string]engine.CreatedSecretVersion)}
				p.pendingServiceUpdates[service.ID] = task
				p.pendingServiceUpdateOrder = append(p.pendingServiceUpdateOrder, task)
			}
			task.Secrets[ref.SecretID] = target
		}
	}
}

func secretReferenceUsesManagedSecret(ref *swarm.SecretReference, secret *engine.ExistingSecret) bool {
	if ref.SecretName == secret.Path {
		return true
	}

	for _, version := range secret.Versions {
		if ref.SecretID == version.ID {
			return true
		}
	}

	return false
}

func (s *Synchronizer) prepareSecretPath(path string) string {
	return strings.ReplaceAll(path, "/", string(s.folderDelimiter))
}
