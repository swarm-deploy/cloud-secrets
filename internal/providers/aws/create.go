package aws

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
)

const (
	maxDescriptionLength = 2048
	maxValueLength       = 65536
)

// CreateSecret only writes to AWS. The following Sync reconciles the new object.
func (p *Provider) CreateSecret(ctx context.Context, req contracts.CreateSecretRequest) (contracts.Secret, error) {
	name, err := p.cfg.createName(req.Path)
	if err != nil {
		return contracts.Secret{}, fmt.Errorf("%w: %w", contracts.ErrInvalidCreateRequest, err)
	}
	if req.Key != "" || len(req.Value) == 0 || len(req.Value) > maxValueLength ||
		!utf8.ValidString(req.Description) || utf8.RuneCountInString(req.Description) > maxDescriptionLength {
		return contracts.Secret{}, fmt.Errorf("%w: invalid AWS key, description or value", contracts.ErrInvalidCreateRequest)
	}
	input := &secretsmanager.CreateSecretInput{Name: aws.String(name)}
	if req.Description != "" {
		input.Description = aws.String(req.Description)
	}
	if utf8.Valid(req.Value) {
		input.SecretString = aws.String(string(req.Value))
	} else {
		input.SecretBinary = req.Value
	}
	out, err := p.client.CreateSecret(ctx, input)
	if err != nil {
		return contracts.Secret{}, createError(err)
	}
	if out == nil || aws.ToString(out.Name) != name {
		return contracts.Secret{}, errors.New("AWS CreateSecret returned inconsistent metadata")
	}
	id := sourceID{arn: aws.ToString(out.ARN), version: aws.ToString(out.VersionId)}
	if _, err = p.identityOf(name, id); err != nil {
		return contracts.Secret{}, err
	}
	p.mu.Lock()
	p.pending[name] = pendingCreate{sourceID: id, expires: p.now().Add(visibilityWindow)}
	p.resetObservations(name)
	p.mu.Unlock()
	return contracts.Secret{Path: req.Path, FullPath: name, VersionID: id.version, Description: req.Description}, nil
}

func createError(err error) error {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return safeError("AWS CreateSecret", err)
	case errors.As(err, new(*types.ResourceExistsException)):
		return contracts.ErrSecretAlreadyExists
	case errors.As(err, new(*types.InvalidParameterException)):
		return contracts.ErrInvalidCreateRequest
	case errors.As(err, new(*types.InvalidRequestException)), errors.As(err, new(*types.PreconditionNotMetException)):
		return contracts.ErrCreateConflict
	default:
		return safeError("AWS CreateSecret", err)
	}
}
