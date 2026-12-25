package aws

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

// ListSecrets publishes a complete, validated snapshot or an error.
func (p *Provider) ListSecrets(ctx context.Context) (map[string]contracts.Secret, error) {
	p.listMu.Lock()
	defer p.listMu.Unlock()

	sources, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	return p.expand(ctx, sources)
}

func (p *Provider) list(ctx context.Context) (map[string]source, error) {
	input := &secretsmanager.ListSecretsInput{}
	if prefix := p.cfg.prefix(); prefix != "" {
		input.Filters = []types.Filter{{Key: types.FilterNameStringTypeName, Values: []string{prefix}}}
	}
	sources := make(map[string]source)
	paginator := secretsmanager.NewListSecretsPaginator(p.client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("AWS ListSecrets: %w", err)
		}
		if err = p.addPage(ctx, sources, page.SecretList); err != nil {
			return nil, err
		}
	}
	return sources, nil
}

func (p *Provider) addPage(ctx context.Context, sources map[string]source, entries []types.SecretListEntry) error {
	for _, entry := range entries {
		name := aws.ToString(entry.Name)
		if name == "" {
			return errors.New("AWS ListSecrets returned an unnamed secret")
		}
		if !strings.HasPrefix(name, p.cfg.prefix()) || entry.DeletedDate != nil {
			continue
		}
		version := currentVersion(entry.SecretVersionsToStages)
		if version == "" {
			continue
		}
		if _, exists := sources[name]; exists {
			return fmt.Errorf("AWS ListSecrets returned duplicate secret %q", name)
		}
		id := sourceID{arn: aws.ToString(entry.ARN), version: version}
		if id.arn == "" {
			return fmt.Errorf("AWS secret %q has no ARN", name)
		}
		path := p.cfg.logicalName(name)
		docker := p.cfg.dockerName(path)
		validName := secretname.Valid
		if slices.ContainsFunc(entry.Tags, func(tag types.Tag) bool { return aws.ToString(tag.Key) == extractTag }) {
			validName = secretname.ValidPrefix
		}
		if !validSegments(name) || !validName(docker) {
			slog.WarnContext(ctx, "Skipping AWS secret with unsupported name", "aws.name", name, "docker.name", docker)
			continue
		}
		selected, err := parseSelection(entry.Tags)
		if err != nil {
			return fmt.Errorf("AWS secret %q: %w", name, err)
		}
		sources[name] = source{
			sourceID: id, name: name, path: path,
			description: aws.ToString(entry.Description), selection: selected,
		}
	}
	return nil
}

type origin struct{ name, field string }

func nameCollisionError(docker string, a, b origin) error {
	if a.name == b.name {
		return fmt.Errorf("AWS secret %q fields %q and %q map to the same Docker secret %q", a.name, a.field, b.field, docker)
	}
	return fmt.Errorf("AWS secrets %q and %q map to the same Docker secret %q", a.name, b.name, docker)
}

func (p *Provider) expand(ctx context.Context, sources map[string]source) (map[string]contracts.Secret, error) {
	secrets := make(map[string]contracts.Secret)
	names := make(map[string]origin)
	fields := make(map[sourceID][]string)
	for _, src := range sources {
		doc := &document{client: p.client, source: src}
		keys := src.selection.fields
		if src.selection.all {
			var err error
			keys, err = p.allFields(ctx, doc)
			if err != nil {
				return nil, fmt.Errorf("extract fields from AWS secret %q: %w", src.name, err)
			}
			fields[src.sourceID] = keys
		} else if keys == nil {
			keys = []string{""}
		}
		for _, field := range keys {
			secret := p.secret(src, field, doc)
			docker := p.cfg.dockerName(secret.Path)
			if src.selection.all && !validField(field) {
				return nil, fmt.Errorf("AWS secret %q has invalid JSON field %q", src.name, field)
			}
			if field != "" && !secretname.Valid(docker) {
				return nil, fmt.Errorf("AWS secret %q field %q maps to invalid Docker secret %q", src.name, field, docker)
			}
			key := strings.ToLower(docker)
			currentOrigin := origin{name: src.name, field: field}
			if previous, exists := names[key]; exists {
				return nil, nameCollisionError(docker, previous, currentOrigin)
			}
			names[key] = currentOrigin
			secrets[secret.Path] = secret
		}
	}
	p.fields = fields
	return secrets, nil
}

func (p *Provider) allFields(ctx context.Context, doc *document) ([]string, error) {
	if cached := p.fields[doc.source.sourceID]; cached != nil {
		return cached, nil
	}
	if err := doc.load(ctx); err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(doc.values)), nil
}
