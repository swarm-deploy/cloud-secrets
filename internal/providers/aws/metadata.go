package aws

import (
	"slices"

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

func (p *Provider) secret(src source, field string, doc *document) contracts.Secret {
	return contracts.Secret{
		VersionID:   src.version,
		Path:        p.cfg.fieldPath(src.path, field),
		FullPath:    src.name,
		Description: src.description,
		Labels:      map[string]string{secretlabels.TypeLabel: string(secretlabels.TypeSecret)},
		GetPayload:  doc.loader(field),
	}
}
