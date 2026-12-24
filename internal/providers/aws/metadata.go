package aws

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	secretlabels "github.com/swarm-deploy/cloud-secrets/pkg/secret-labels"
)

const (
	current    = "AWSCURRENT"
	extractTag = "cloud-secrets.extract"
)

var (
	accountPattern   = regexp.MustCompile(`^[0-9]{12}$`)
	suffixPattern    = regexp.MustCompile(`^[a-zA-Z0-9]{6}$`)
	partitionPattern = regexp.MustCompile(`^aws(-[a-z0-9]+)*$`)
	versionPattern   = regexp.MustCompile(`^[a-zA-Z0-9_-]{32,64}$`)
)

func (p *Provider) validateSource(name string, id sourceID) error {
	a, err := arn.Parse(id.arn)
	suffix, ok := strings.CutPrefix(a.Resource, "secret:"+name+"-")
	if err != nil || !ok || !suffixPattern.MatchString(suffix) || !partitionPattern.MatchString(a.Partition) ||
		a.Service != "secretsmanager" || a.Region != p.cfg.Region || !accountPattern.MatchString(a.AccountID) ||
		!versionPattern.MatchString(id.version) {
		return errors.New("invalid AWS secret identity or version")
	}
	return nil
}

type source struct {
	sourceID
	name, path, description string
	selection               selection
}

func currentVersion(stages map[string][]string) (string, error) {
	var version string
	for id, labels := range stages {
		if !slices.Contains(labels, current) {
			continue
		}
		if version != "" || !versionPattern.MatchString(id) {
			return "", errors.New("invalid or ambiguous AWS AWSCURRENT version")
		}
		version = id
	}
	if version == "" {
		return "", errors.New("missing AWS AWSCURRENT version")
	}
	return version, nil
}

func (p *Provider) metadata(entry types.SecretListEntry) (source, error) {
	name := aws.ToString(entry.Name)
	path, err := p.cfg.logicalName(name)
	if err != nil {
		return source{}, err
	}
	version, err := currentVersion(entry.SecretVersionsToStages)
	if err != nil {
		return source{}, err
	}
	id := sourceID{arn: aws.ToString(entry.ARN), version: version}
	if err = p.validateSource(name, id); err != nil {
		return source{}, err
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
