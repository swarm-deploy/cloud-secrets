package aws

import (
	"errors"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	secretlabels "github.com/swarm-deploy/cloud-secrets/pkg/secret-labels"
)

const (
	current    = "AWSCURRENT"
	extractTag = "cloud-secrets.extract"
)

type source struct {
	sourceID
	name, path, description string
	selection               selection
}

func currentVersion(stages map[string][]string) string {
	for id, labels := range stages {
		if slices.Contains(labels, current) {
			return id
		}
	}
	return ""
}

func (p *Provider) metadata(entry types.SecretListEntry, version string) (source, error) {
	name := aws.ToString(entry.Name)
	path, err := p.cfg.logicalName(name)
	if err != nil {
		return source{}, err
	}
	id := sourceID{arn: aws.ToString(entry.ARN), version: version}
	if id.arn == "" {
		return source{}, errors.New("missing ARN")
	}
	fields, err := parseSelection(entry.Tags)
	if err != nil {
		return source{}, err
	}
	return source{sourceID: id, name: name, path: path,
		description: aws.ToString(entry.Description), selection: fields}, nil
}

func (p *Provider) secret(src source, field string, doc *document) contracts.Secret {
	return contracts.Secret{
		VersionID:   src.version,
		Path:        p.cfg.fieldPath(strings.TrimPrefix(src.path, "/"), field),
		FullPath:    src.name,
		Description: src.description,
		Labels:      map[string]string{secretlabels.TypeLabel: string(secretlabels.TypeSecret)},
		GetPayload:  doc.loader(field),
	}
}
