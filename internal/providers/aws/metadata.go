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
	current        = "AWSCURRENT"
	extractTag     = "cloud-secrets.extract"
	accountLabel   = "aws.secretsmanager.account"
	partitionLabel = "aws.secretsmanager.partition"
	regionLabel    = "aws.secretsmanager.region"
	suffixLabel    = "aws.secretsmanager.suffix"
	fieldLabel     = "aws.secretsmanager.field"
	scopeLabel     = "aws.secretsmanager.scope"
)

var (
	accountPattern   = regexp.MustCompile(`^[0-9]{12}$`)
	suffixPattern    = regexp.MustCompile(`^[a-zA-Z0-9]{6}$`)
	partitionPattern = regexp.MustCompile(`^aws(-[a-z0-9]+)*$`)
	versionPattern   = regexp.MustCompile(`^[a-zA-Z0-9_-]{32,64}$`)
)

type identity struct {
	partition, account, suffix string
}

func (p *Provider) identityOf(name string, id sourceID) (identity, error) {
	a, err := arn.Parse(id.arn)
	suffix, ok := strings.CutPrefix(a.Resource, "secret:"+name+"-")
	if err != nil || !ok || !suffixPattern.MatchString(suffix) || !partitionPattern.MatchString(a.Partition) ||
		a.Service != "secretsmanager" || a.Region != p.cfg.Region || !accountPattern.MatchString(a.AccountID) ||
		!versionPattern.MatchString(id.version) {
		return identity{}, errors.New("invalid AWS secret identity or version")
	}
	return identity{partition: a.Partition, account: a.AccountID, suffix: suffix}, nil
}

type source struct {
	sourceID
	owner                   identity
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
	owner, err := p.identityOf(name, id)
	if err != nil {
		return source{}, err
	}
	fields, err := parseSelection(entry.Tags)
	if err != nil {
		return source{}, err
	}
	return source{sourceID: id, owner: owner, name: name, path: path,
		description: aws.ToString(entry.Description), selection: fields}, nil
}

func (p *Provider) secret(src source, field string, doc *document) contracts.Secret {
	path := p.cfg.fieldPath(src.path, field)
	return contracts.Secret{
		VersionID: src.version, Path: path, FullPath: src.name,
		DockerPath: strings.TrimPrefix(path, "/"), Description: src.description,
		Labels: map[string]string{
			secretlabels.TypeLabel: string(secretlabels.TypeSecret),
			accountLabel:           src.owner.account, partitionLabel: src.owner.partition,
			regionLabel: p.cfg.Region, suffixLabel: src.owner.suffix,
			fieldLabel: field, scopeLabel: p.cfg.prefix(),
		},
		GetPayload: doc.loader(field),
	}
}
