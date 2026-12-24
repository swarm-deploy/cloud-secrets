package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
)

// ListSecrets publishes a complete, validated snapshot or an error.
func (p *Provider) ListSecrets(ctx context.Context) (map[string]contracts.Secret, error) {
	p.listMu.Lock()
	defer p.listMu.Unlock()

	p.mu.Lock()
	p.listed = nil
	for name, created := range p.pending {
		if !p.now().Before(created.expires) {
			delete(p.pending, name)
		}
	}
	pending := maps.Clone(p.pending)
	p.mu.Unlock()

	// A partial page or a failed expansion may have revealed a restored source.
	// An unsuccessful list must never carry an earlier absence into the next cycle.
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.listed == nil {
			clear(p.observations)
		}
	}()

	sources, err := p.list(ctx)
	if err != nil {
		return nil, err
	}
	confirmed, err := p.includeCreated(ctx, sources, pending)
	if err != nil {
		return nil, err
	}
	secrets, fields, err := p.expand(ctx, sources, pending, confirmed)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fields = fields
	p.listed = make(map[string]listedSource, len(sources))
	for name, src := range sources {
		p.listed[name] = listedSource{sourceID: src.sourceID, selection: src.selection}
		if created, ok := confirmed[name]; ok && created.readVersion == src.version && p.pending[name] == created {
			delete(p.pending, name)
		}
	}
	for key, previous := range p.observations {
		src, present := sources[key.name]
		if present && (previous.missing || src.sourceID != previous.sourceID || src.selection.includes(key.field)) {
			delete(p.observations, key)
		}
	}
	return secrets, nil
}

func (p *Provider) list(ctx context.Context) (map[string]source, error) {
	input := &secretsmanager.ListSecretsInput{}
	if prefix := p.cfg.prefix(); prefix != "" {
		input.Filters = []types.Filter{{Key: types.FilterNameStringTypeName, Values: []string{prefix}}}
	}
	sources := make(map[string]source)
	seenTokens := make(map[string]bool)
	for {
		page, err := p.client.ListSecrets(ctx, input)
		if err != nil {
			return nil, safeError("AWS ListSecrets", err)
		}
		if page == nil {
			return nil, errors.New("AWS ListSecrets returned no page")
		}
		if err = p.addPage(sources, page.SecretList); err != nil {
			return nil, err
		}
		if page.NextToken == nil {
			return sources, nil
		}
		token := aws.ToString(page.NextToken)
		if token == "" || seenTokens[token] {
			return nil, errors.New("invalid or repeated AWS ListSecrets page token")
		}
		seenTokens[token] = true
		next := *input
		next.NextToken = page.NextToken
		input = &next
	}
}

func (p *Provider) addPage(sources map[string]source, entries []types.SecretListEntry) error {
	for _, entry := range entries {
		name := aws.ToString(entry.Name)
		if name == "" {
			return errors.New("AWS ListSecrets returned an unnamed secret")
		}
		if !strings.HasPrefix(name, p.cfg.prefix()) {
			continue
		}
		if entry.DeletedDate != nil {
			p.mu.Lock()
			p.resetObservations(name)
			p.mu.Unlock()
			continue
		}
		if _, exists := sources[name]; exists {
			return errors.New("AWS ListSecrets returned a duplicate name")
		}
		src, err := p.metadata(entry)
		if err != nil {
			return fmt.Errorf("AWS ListSecrets metadata: %w", err)
		}
		sources[name] = src
	}
	return nil
}

func (p *Provider) includeCreated(
	ctx context.Context, sources map[string]source, pending map[string]pendingCreate,
) (map[string]pendingCreate, error) {
	confirmed := make(map[string]pendingCreate)
	for name, created := range pending {
		listed, found := sources[name]
		if found && listed.arn == created.arn &&
			(listed.version == created.version || listed.version == created.readVersion) {
			confirmed[name] = created
			continue
		}
		out, err := p.describe(ctx, created.arn)
		if err != nil {
			return nil, fmt.Errorf("confirm AWS creation, retry Sync: %w", err)
		}
		if out == nil || out.DeletedDate != nil || aws.ToString(out.Name) != name || aws.ToString(out.ARN) != created.arn {
			return nil, errors.New("AWS creation is not yet visible, retry Sync")
		}
		src, err := p.described(out)
		if err != nil {
			return nil, fmt.Errorf("confirm AWS creation, retry Sync: %w", err)
		}
		if found && listed.arn == src.arn && listed.version != src.version {
			return nil, errors.New("conflicting AWS versions after creation, retry Sync")
		}
		if found && listed.sourceID == src.sourceID {
			confirmed[name] = created
		}
		sources[name] = src
	}
	return confirmed, nil
}

var errMissingSource = errors.New("AWS DescribeSecret: ResourceNotFoundException")

func (p *Provider) describe(ctx context.Context, id string) (*secretsmanager.DescribeSecretOutput, error) {
	out, err := p.client.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: aws.String(id)})
	if err != nil {
		if errors.As(err, new(*types.ResourceNotFoundException)) {
			return nil, errMissingSource
		}
		return nil, safeError("AWS DescribeSecret", err)
	}
	if out == nil {
		return nil, errors.New("AWS DescribeSecret returned no metadata")
	}
	return out, nil
}

func (p *Provider) described(out *secretsmanager.DescribeSecretOutput) (source, error) {
	return p.metadata(types.SecretListEntry{ARN: out.ARN, Name: out.Name,
		SecretVersionsToStages: out.VersionIdsToStages, Tags: out.Tags, Description: out.Description})
}

func (p *Provider) expand(
	ctx context.Context, sources map[string]source, pending, confirmed map[string]pendingCreate,
) (map[string]contracts.Secret, map[sourceID][]string, error) {
	secrets := make(map[string]contracts.Secret)
	names := make(map[string]bool)
	fields := make(map[sourceID][]string)
	for name, src := range sources {
		_, listed := confirmed[name]
		doc := p.newDocument(src, pending[name], listed)
		keys := src.selection.fields
		if src.selection.all {
			var err error
			keys, err = p.allFields(ctx, doc)
			if err != nil {
				return nil, nil, err
			}
			fields[src.sourceID] = keys
			src.selection.fields = keys
			sources[name] = src
		} else if keys == nil {
			keys = []string{""}
		}
		for _, field := range keys {
			secret := p.secret(src, field, doc)
			docker, err := p.cfg.dockerName(secret.Path)
			if err != nil || (src.selection.all && !dockerName.MatchString(field)) {
				return nil, nil, errors.New("invalid AWS secret or extracted Docker field name")
			}
			key := strings.ToLower(docker)
			if names[key] {
				return nil, nil, errors.New("AWS secrets map to the same Docker secret name")
			}
			names[key] = true
			secrets[secret.Path] = secret
		}
	}
	return secrets, fields, nil
}

func (p *Provider) newDocument(src source, created pendingCreate, listed bool) *document {
	doc := &document{client: p.client, source: src}
	if created.arn != "" {
		doc.confirm = func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			current := p.pending[src.name]
			if current.sourceID != created.sourceID || current.expires != created.expires {
				return
			}
			if listed {
				delete(p.pending, src.name)
				return
			}
			current.readVersion = src.version
			p.pending[src.name] = current
		}
	}
	return doc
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
