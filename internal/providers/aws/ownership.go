package aws

import (
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	secretlabels "github.com/swarm-deploy/cloud-secrets/pkg/secret-labels"
)

type orphanKey struct {
	name, field string
	owner       identity
}

func (key orphanKey) arn(region string) string {
	return arn.ARN{Partition: key.owner.partition, Service: "secretsmanager", Region: region,
		AccountID: key.owner.account, Resource: "secret:" + key.name + "-" + key.owner.suffix}.String()
}

func (p *Provider) ownerOf(version engine.ExistingSecretVersion, path string) (orphanKey, bool) {
	labels := version.Labels
	field, tagged := labels[fieldLabel]
	scope, scoped := labels[scopeLabel]
	if !version.Managed || version.ID == "" || !tagged || !scoped || scope != p.cfg.prefix() ||
		labels[regionLabel] != p.cfg.Region || version.Type != string(secretlabels.TypeSecret) ||
		(field != "" && !dockerName.MatchString(field)) || !versionPattern.MatchString(version.ExternalID) {
		return orphanKey{}, false
	}
	owner := identity{partition: labels[partitionLabel], account: labels[accountLabel], suffix: labels[suffixLabel]}
	if !partitionPattern.MatchString(owner.partition) || !accountPattern.MatchString(owner.account) ||
		!suffixPattern.MatchString(owner.suffix) {
		return orphanKey{}, false
	}
	name, err := p.cfg.logicalName(version.ExternalPath)
	if err != nil {
		return orphanKey{}, false
	}
	docker, err := p.cfg.dockerName(p.cfg.fieldPath(name, field))
	if err != nil || docker != path {
		return orphanKey{}, false
	}
	return orphanKey{name: version.ExternalPath, field: field, owner: owner}, true
}

func (p *Provider) groupOwner(existing *engine.ExistingSecret, rotating bool) (orphanKey, bool) {
	if !existing.Managed || existing.ID == "" || len(existing.Versions) == 0 {
		return orphanKey{}, false
	}
	var parent orphanKey
	for _, version := range existing.Versions {
		if version.ID == existing.ID {
			var ok bool
			parent, ok = p.ownerOf(version, existing.Path)
			if !ok || parent.name != existing.ExternalPath || version.Name != existing.Path {
				return orphanKey{}, false
			}
			break
		}
	}
	if parent.name == "" {
		return orphanKey{}, false
	}
	for _, version := range existing.Versions {
		owner, ok := p.ownerOf(version, existing.Path)
		if rotating {
			// A temporary version may already belong to a replacement of the same AWS name.
			owner.owner.suffix = parent.owner.suffix
		}
		if !ok || owner != parent {
			return orphanKey{}, false
		}
	}
	return parent, true
}

// ValidateExisting rejects collisions with another source or an unmanaged version.
func (p *Provider) ValidateExisting(secret contracts.Secret, existing *engine.ExistingSecret) error {
	owner, ok := p.groupOwner(existing, true)
	if !ok || owner.name != secret.FullPath || owner.field != secret.Labels[fieldLabel] ||
		owner.owner.account != secret.Labels[accountLabel] || owner.owner.partition != secret.Labels[partitionLabel] {
		return errors.New("conflicting or incomplete AWS ownership metadata")
	}
	return nil
}

// SameSource distinguishes replacements even when the version ID was reused.
func (p *Provider) SameSource(secret contracts.Secret, version engine.ExistingSecretVersion) bool {
	return version.ExternalPath == secret.FullPath && version.Labels[suffixLabel] == secret.Labels[suffixLabel]
}
