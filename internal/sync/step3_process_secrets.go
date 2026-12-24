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
	// Providers with ownership checks validate every changed document before the
	// first write. Unchanged versions never need their payloads loaded.
	var preloaded map[string][]byte
	if _, ok := s.secretProvider.(contracts.ReconciliationPolicy); ok {
		preloaded = make(map[string][]byte)
		for _, secret := range payload.externalSecrets {
			existing := payload.swarmSecretsMap[s.prepareSecretPath(secret.LogicalPath())]
			if s.isCurrent(existing, secret) {
				continue
			}
			value, err := secret.GetPayload(ctx)
			if err != nil {
				return fmt.Errorf("get payload of secret %q: %w", secret.Path, err)
			}
			preloaded[secret.Path] = value
		}
	}
	for _, externalSecret := range payload.externalSecrets {
		err := s.processExternalSecret(ctx, payload, externalSecret, preloaded)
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
	preloaded map[string][]byte,
) error {
	fixedSecretPath := s.prepareSecretPath(externalSecret.LogicalPath())
	swarmSecret := payload.swarmSecretsMap[fixedSecretPath]
	if s.isCurrent(swarmSecret, externalSecret) {
		payload.enqueueServiceUpdates(swarmSecret, engine.CreatedSecretVersion{ID: swarmSecret.ID, Name: swarmSecret.Path})

		if swarmSecret.Managed && len(swarmSecret.Versions) > 1 {
			payload.pendingVersionRemovals = append(payload.pendingVersionRemovals, SecretVersionRemoval{
				Secret: swarmSecret,
			})
		}

		payload.result.Skipped++

		return nil
	}

	value, loaded := preloaded[externalSecret.Path]
	if !loaded {
		var err error
		value, err = externalSecret.GetPayload(ctx)
		if err != nil {
			return fmt.Errorf("get payload of secret %q: %w", externalSecret.Path, err)
		}
	}
	if swarmSecret == nil {
		return s.createMissingSecret(ctx, &payload.result, externalSecret, fixedSecretPath, value)
	}
	return s.createUpdatedSecretVersion(ctx, payload, externalSecret, swarmSecret, value)
}

func (s *Synchronizer) isCurrent(existing *engine.ExistingSecret, secret contracts.Secret) bool {
	return existing != nil && slices.ContainsFunc(existing.Versions, func(v engine.ExistingSecretVersion) bool {
		return v.ID == existing.ID && v.ExternalID == secret.VersionID && s.sameSource(secret, v)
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
	value []byte,
) error {
	secretPayload := s.updatedSecretVersion(externalSecret, value)
	var err error
	var target engine.CreatedSecretVersion
	obsolete := *swarmSecret
	staged := s.stagedVersionIndex(swarmSecret, externalSecret)
	if staged >= 0 {
		// Resume with the actual Docker name, which may be a generated UUID.
		version := swarmSecret.Versions[staged]
		target = engine.CreatedSecretVersion{ID: version.ID, Name: version.Name}
		obsolete.Versions = slices.Delete(slices.Clone(swarmSecret.Versions), staged, staged+1)
	} else {
		secretPayload.Path = payload.reserveVersionName(secretPayload.Path)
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

	payload.enqueueServiceUpdates(swarmSecret, target)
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

// reserveVersionName avoids collisions with stable names and other temporary versions.
func (p *syncPayload) reserveVersionName(name string) string {
	for {
		key := strings.ToLower(name)
		if _, occupied := p.reservedNames[key]; !occupied {
			p.reservedNames[key] = struct{}{}
			return name
		}
		name = uuid.NewString()
	}
}

func (s *Synchronizer) sameSource(secret contracts.Secret, version engine.ExistingSecretVersion) bool {
	policy, ok := s.secretProvider.(contracts.ReconciliationPolicy)
	return !ok || policy.SameSource(secret, version)
}

func (s *Synchronizer) stagedVersionIndex(parent *engine.ExistingSecret, secret contracts.Secret) int {
	return slices.IndexFunc(parent.Versions, func(v engine.ExistingSecretVersion) bool {
		if !v.Managed || v.ID == parent.ID || v.ExternalID != secret.VersionID {
			return false
		}
		if v.ExternalPath == secret.FullPath && s.sameSource(secret, v) {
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
		Path:        secretname.Generate(externalSecret.LogicalPath(), s.folderDelimiter, externalSecret.VersionID),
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
