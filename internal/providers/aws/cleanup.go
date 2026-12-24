package aws

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
)

type observation struct {
	sourceID
	missing bool
	since   time.Time
}

// resetObservations is called with mu held on positive evidence, including Create.
func (p *Provider) resetObservations(name string) {
	for key := range p.observations {
		if key.name == name {
			delete(p.observations, key)
		}
	}
}

// FilterOrphans checks the whole plan before allowing any Docker removals.
// The listing is consumed once, so repeated checks cannot count as new cycles.
func (p *Provider) FilterOrphans(
	ctx context.Context, candidates []*engine.ExistingSecret,
) ([]*engine.ExistingSecret, error) {
	p.listMu.Lock()
	defer p.listMu.Unlock()
	p.mu.Lock()
	listed := p.listed
	p.listed = nil
	previous := p.observations
	p.observations = make(map[orphanKey]observation)
	pending := maps.Clone(p.pending)
	p.mu.Unlock()
	if listed == nil || len(candidates) == 0 {
		return nil, nil
	}
	owned, err := p.ownedCandidates(candidates, pending)
	if err != nil || len(owned) == 0 {
		return nil, err
	}
	checked, approved, err := p.planCleanup(ctx, owned, listed, previous)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for name, created := range p.pending {
		if created != pending[name] {
			return nil, errors.New("AWS creation during orphan verification, retry Sync")
		}
	}
	p.observations = checked
	return approved, nil
}

func (p *Provider) ownedCandidates(
	candidates []*engine.ExistingSecret, pending map[string]pendingCreate,
) (map[orphanKey]*engine.ExistingSecret, error) {
	owned := make(map[orphanKey]*engine.ExistingSecret)
	for _, candidate := range candidates {
		key, ok := p.groupOwner(candidate, false)
		if !ok {
			continue
		}
		if _, created := pending[key.name]; created {
			continue
		}
		if _, exists := owned[key]; exists {
			return nil, errors.New("ambiguous AWS Docker secret ownership")
		}
		owned[key] = candidate
	}
	return owned, nil
}

func (p *Provider) planCleanup(
	ctx context.Context, owned map[orphanKey]*engine.ExistingSecret,
	listed map[string]source, previous map[orphanKey]observation,
) (map[orphanKey]observation, []*engine.ExistingSecret, error) {
	account, err := p.account(ctx)
	if err != nil {
		return nil, nil, err
	}
	checked := make(map[orphanKey]observation)
	var approved []*engine.ExistingSecret
	for key, candidate := range owned {
		if key.owner.account != account {
			continue
		}
		observed, checkErr := p.checkOrphan(ctx, key, listed)
		if checkErr != nil {
			return nil, nil, checkErr
		}
		if observed.since.IsZero() {
			continue
		}
		if last, ok := previous[key]; ok && last.missing == observed.missing && last.sourceID == observed.sourceID {
			if observed.since.Sub(last.since) >= visibilityWindow {
				approved = append(approved, candidate)
			}
			observed.since = last.since
		}
		checked[key] = observed
	}
	return checked, approved, nil
}

func (p *Provider) account(ctx context.Context) (string, error) {
	out, err := p.identity.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", safeError("AWS STS GetCallerIdentity", err)
	}
	if out == nil || !accountPattern.MatchString(aws.ToString(out.Account)) {
		return "", errors.New("unable to confirm AWS account for cleanup")
	}
	return *out.Account, nil
}

func (p *Provider) checkOrphan(ctx context.Context, key orphanKey, listed map[string]source) (observation, error) {
	out, err := p.describe(ctx, key.name)
	src, found := listed[key.name]
	if errors.Is(err, errMissingSource) {
		if found {
			return observation{}, errors.New("AWS ListSecrets and DescribeSecret disagree on source presence")
		}
		return p.checkMissing(ctx, key)
	}
	if err != nil {
		return observation{}, err
	}
	if aws.ToString(out.Name) != key.name || aws.ToString(out.ARN) != key.arn(p.cfg.Region) || out.DeletedDate != nil {
		// A replacement or a recoverable deletion must never authorize removal.
		return observation{}, nil
	}
	live, err := p.described(out)
	if err != nil {
		return observation{}, err
	}
	if !found || src.sourceID != live.sourceID || src.selection.all != live.selection.all ||
		(!live.selection.all && !slices.Equal(src.selection.fields, live.selection.fields)) {
		return observation{}, errors.New("AWS ListSecrets and DescribeSecret disagree on version or extraction")
	}
	if src.selection.includes(key.field) {
		return observation{}, nil
	}
	return observation{sourceID: src.sourceID, since: p.now()}, nil
}

func (p *Provider) checkMissing(ctx context.Context, key orphanKey) (observation, error) {
	_, err := p.describe(ctx, key.arn(p.cfg.Region))
	if !errors.Is(err, errMissingSource) {
		return observation{}, err
	}
	return observation{missing: true, since: p.now()}, nil
}
