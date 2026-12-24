package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/swarm"
	dock "github.com/moby/moby/client"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	secretlabels "github.com/swarm-deploy/cloud-secrets/pkg/secret-labels"
)

type DockerClient struct {
	client  dock.APIClient
	metrics metrics.Docker
}

func NewDockerClient(client dock.APIClient, dockerMetrics metrics.Docker) *DockerClient {
	return &DockerClient{
		client:  client,
		metrics: dockerMetrics,
	}
}

func (c *DockerClient) RemoveSecret(ctx context.Context, id string) error {
	startedAt := time.Now()
	defer func() {
		c.metrics.RecordRequest("remove_secret", time.Since(startedAt))
	}()

	_, err := c.client.SecretRemove(ctx, id, dock.SecretRemoveOptions{})
	if err != nil {
		if errdefs.IsNotFound(err) {
			return &SecretNotFoundError{ID: id}
		}

		return fmt.Errorf("remove secret in swarm: %w", err)
	}

	return nil
}

func (c *DockerClient) CreateSecretVersion(
	ctx context.Context,
	secret ExistingSecret,
	version CreatingSecretVersion,
) (CreatedSecretVersion, error) {
	startedAt := time.Now()
	defer func() {
		c.metrics.RecordRequest("create_secret_version", time.Since(startedAt))
	}()

	resp, err := c.client.SecretCreate(ctx, dock.SecretCreateOptions{
		Spec: swarm.SecretSpec{
			Annotations: swarm.Annotations{
				Name: version.Path,
				Labels: secretLabels(version.Labels, secretlabels.Metadata{
					Managed: true, LogicalPath: secret.Path, ExternalPath: secret.ExternalPath,
					ExternalVersionID: version.ExternalID, Description: version.Description,
				}),
			},
			Data: version.Value,
		},
	})
	if err != nil {
		return CreatedSecretVersion{}, fmt.Errorf("create secret: %w", err)
	}

	return CreatedSecretVersion{
		ID:   resp.ID,
		Name: version.Path,
	}, err
}

func (c *DockerClient) CreateSecret(ctx context.Context, spec CreatingSecret) error {
	startedAt := time.Now()
	defer func() {
		c.metrics.RecordRequest("create_secret", time.Since(startedAt))
	}()

	_, err := c.client.SecretCreate(ctx, dock.SecretCreateOptions{
		Spec: swarm.SecretSpec{
			Annotations: swarm.Annotations{
				Name: spec.Path,
				Labels: secretLabels(spec.Labels, secretlabels.Metadata{
					Managed: true, LogicalPath: spec.Path, ExternalPath: spec.ExternalPath,
					ExternalVersionID: spec.ExternalVersionID, Description: spec.Description,
				}),
			},
			Data: spec.Value,
		},
	})
	return err
}

func (c *DockerClient) GetContainerID(ctx context.Context, labelKV string) (string, error) {
	filter := dock.Filters{}

	filter.Add("label", labelKV)

	containers, err := c.client.ContainerList(ctx, dock.ContainerListOptions{
		Limit:   1,
		Filters: filter,
	})
	if err != nil {
		return "", fmt.Errorf("list containers: %w", err)
	}

	if len(containers.Items) == 0 {
		return "", errors.New("no containers found")
	}

	return containers.Items[0].ID, nil
}

func (c *DockerClient) SighUPContainer(ctx context.Context, id string) error {
	_, err := c.client.ContainerKill(ctx, id, dock.ContainerKillOptions{
		Signal: "SIGHUP",
	})
	return err
}

func (c *DockerClient) MapSecrets(ctx context.Context) (map[string]*ExistingSecret, error) {
	groups, _, err := c.SecretInventory(ctx)
	return groups, err
}

// SecretInventory keeps unmanaged names and interrupted temporary versions reserved.
func (c *DockerClient) SecretInventory(ctx context.Context) (map[string]*ExistingSecret, map[string]struct{}, error) {
	startedAt := time.Now()

	secrets, err := c.client.SecretList(ctx, dock.SecretListOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("list swarm secrets: %w", err)
	}
	c.metrics.RecordRequest("list_secrets", time.Since(startedAt))

	slog.DebugContext(ctx, "[engine] fetched secrets", slog.Int("secrets.count", len(secrets.Items)))

	secretsMap := map[string]*ExistingSecret{}
	names := make(map[string]struct{}, len(secrets.Items))

	// collect secrets
	for _, secret := range secrets.Items {
		names[strings.ToLower(secret.Spec.Name)] = struct{}{}
		path := secret.Spec.Labels[secretlabels.LogicalPathLabel]
		if path == "" || path != secret.Spec.Name {
			continue
		}

		version := existingVersion(ctx, secret)
		secretsMap[path] = &ExistingSecret{
			ID:            secret.ID,
			Path:          path,
			ExternalPath:  version.ExternalPath,
			Managed:       version.Managed,
			Versions:      []ExistingSecretVersion{version},
			latestVersion: version,
		}
	}

	// collect versions
	for _, secret := range secrets.Items {
		path := secret.Spec.Labels[secretlabels.LogicalPathLabel]
		if path == "" || path == secret.Spec.Name {
			continue
		}

		parent, ok := secretsMap[path]
		if !ok {
			slog.WarnContext(ctx, "[engine] no found secret for version", slog.String("path", path))
			continue
		}

		version := existingVersion(ctx, secret)
		parent.Versions = append(parent.Versions, version)
		parent.Managed = parent.Managed || version.Managed

		if secret.UpdatedAt.After(parent.latestVersion.updatedAt) {
			parent.latestVersion = version
		}
	}

	return secretsMap, names, nil
}

func existingVersion(ctx context.Context, secret swarm.Secret) ExistingSecretVersion {
	meta, err := secretlabels.Parse(secret.Spec.Labels)
	if err != nil {
		slog.ErrorContext(ctx, "[engine] invalid secret metadata", slog.String("secret.id", secret.ID), slog.Any("err", err))
	}
	return ExistingSecretVersion{
		Labels:       secret.Spec.Labels,
		ID:           secret.ID,
		Name:         secret.Spec.Name,
		Type:         string(meta.Type),
		Managed:      meta.Managed,
		ExternalPath: meta.ExternalPath,
		ExternalID:   meta.ExternalVersionID,
		updatedAt:    secret.UpdatedAt,
	}
}

func (v *ExistingSecret) LatestVersion() ExistingSecretVersion {
	if v.latestVersion.ID == "" && len(v.Versions) > 0 {
		latest := v.Versions[0]
		for _, version := range v.Versions[1:] {
			if version.updatedAt.After(latest.updatedAt) {
				latest = version
			}
		}

		return latest
	}

	return v.latestVersion
}

// Provider metadata cannot override reconciliation labels.
func secretLabels(provider map[string]string, meta secretlabels.Metadata) map[string]string {
	internal := meta.Labels()
	for key, value := range provider {
		if _, reserved := internal[key]; !reserved && !strings.HasPrefix(key, "cloud-secrets.") {
			internal[key] = value
		}
	}
	return internal
}
