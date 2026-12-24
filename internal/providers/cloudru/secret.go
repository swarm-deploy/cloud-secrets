package cloudru

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	v2 "github.com/cloudru-tech/secret-manager-sdk/api/v2"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	secretlabels "github.com/swarm-deploy/cloud-secrets/pkg/secret-labels"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type secretProvider struct {
	cfg           Config
	secretService secretServiceClient
}

// CreateSecret creates a Cloud.ru Secret Manager secret in the configured scope.
func (p *secretProvider) CreateSecret(
	ctx context.Context, req contracts.CreateSecretRequest,
) (contracts.Secret, error) {
	if req.Key != "" {
		return contracts.Secret{}, fmt.Errorf("%w: key must be empty for Cloud.ru", contracts.ErrInvalidCreateRequest)
	}

	logicalPath, fullPath, err := p.createSecretPath(req.Path)
	if err != nil {
		return contracts.Secret{}, err
	}

	_, err = p.secretService.Create(ctx, &v2.CreateSecretRequest{
		ProjectId:   p.cfg.ProjectID,
		Path:        fullPath,
		Description: req.Description,
		Payload:     wrapperspb.Bytes(req.Value),
	})
	if err != nil {
		code := status.Code(err)
		if code == codes.AlreadyExists {
			return contracts.Secret{}, fmt.Errorf("%w: Cloud.ru secret %q", contracts.ErrSecretAlreadyExists, logicalPath)
		}
		if code == codes.InvalidArgument {
			return contracts.Secret{}, fmt.Errorf(
				"%w: Cloud.ru rejected path %q: %w",
				contracts.ErrInvalidCreateRequest,
				logicalPath,
				err,
			)
		}

		return contracts.Secret{}, fmt.Errorf("create Cloud.ru secret %q: %w", logicalPath, err)
	}

	return contracts.Secret{
		Path:        logicalPath,
		FullPath:    fullPath,
		Description: req.Description,
		WebURL:      p.secretWebURL(fullPath),
	}, nil
}

// CreateSecretVersion adds a version to a Secret Manager secret in the configured scope.
func (p *Provider) CreateSecretVersion(ctx context.Context, path string, value []byte) (string, error) {
	_, fullPath, err := p.secrets.createSecretPath(path)
	if err != nil {
		return "", err
	}
	resp, err := p.secrets.secretService.AddVersion(ctx, &v2.AddVersionRequest{
		ProjectId: p.secrets.cfg.ProjectID,
		Path:      fullPath,
		Payload:   wrapperspb.Bytes(value),
	})
	if err != nil {
		return "", fmt.Errorf("add version to Cloud.ru secret %q: %w", path, err)
	}
	return strconv.Itoa(int(resp.GetVersion().GetId())), nil
}

// DeleteSecret deletes a scoped Secret Manager secret. Force also removes active versions.
func (p *Provider) DeleteSecret(ctx context.Context, path string, force bool) error {
	_, fullPath, err := p.secrets.createSecretPath(path)
	if err != nil {
		return err
	}
	_, err = p.secrets.secretService.Delete(ctx, &v2.DeleteSecretRequest{
		ProjectId: p.secrets.cfg.ProjectID,
		Path:      fullPath,
		Force:     force,
	})
	if err != nil {
		return fmt.Errorf("delete Cloud.ru secret %q: %w", path, err)
	}
	return nil
}

func (p *secretProvider) secretWebURL(path string) string {
	managerURL := url.URL{
		Scheme: "https",
		Host:   "console.cloud.ru",
		Path:   "/spa/secret-manager/show/" + path,
	}
	query := managerURL.Query()
	query.Set("projectId", p.cfg.ProjectID)
	managerURL.RawQuery = query.Encode()

	return managerURL.String()
}

func (p *secretProvider) getPayload(ctx context.Context, key string) ([]byte, error) {
	resp, err := p.secretService.Access(ctx, &v2.AccessSecretRequest{
		Path:      p.resolveSecretPath(key),
		ProjectId: p.cfg.ProjectID,
	})
	if err != nil {
		return nil, fmt.Errorf("access secret %q: %w", key, err)
	}

	return resp.GetPayload().GetValue(), nil
}

func (p *secretProvider) ListSecrets(ctx context.Context) (map[string]contracts.Secret, error) {
	req := &v2.SearchSecretRequest{
		ProjectId: p.cfg.ProjectID,
		Depth:     -1,
	}

	if rootFolder := string(p.cfg.RootFolder); rootFolder != "" {
		req.Path = rootFolder
	}

	secretsResp, err := p.secretService.Search(ctx, req)
	if err != nil {
		return nil, err
	}

	secretsMap := map[string]contracts.Secret{}

	for _, secret := range secretsResp.Secrets {
		mapped, merr := p.mapSecret(secret)
		if merr != nil {
			return nil, fmt.Errorf("map secret %q: %w", secret.Name, merr)
		}

		secretsMap[secret.Path] = mapped
	}

	return secretsMap, nil
}

func (p *secretProvider) createSecretPath(value string) (string, string, error) {
	normalized := strings.Trim(strings.TrimSpace(value), "/")
	if normalized == "" {
		return "", "", fmt.Errorf("%w: path is required", contracts.ErrInvalidCreateRequest)
	}

	for _, segment := range strings.Split(normalized, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", "", fmt.Errorf("%w: path contains an invalid segment", contracts.ErrInvalidCreateRequest)
		}
	}

	rootFolder := string(p.cfg.RootFolder)
	if rootFolder == "" {
		return normalized, normalized, nil
	}

	if p.cfg.RootFolderOmitPrefix {
		fullPath := p.resolveSecretPath(normalized)
		logicalPath, err := p.scopeSecretPath(fullPath)
		if err != nil {
			return "", "", fmt.Errorf("%w: %w", contracts.ErrInvalidCreateRequest, err)
		}

		return logicalPath, fullPath, nil
	}

	if normalized == rootFolder || !strings.HasPrefix(normalized, rootFolder+"/") {
		return "", "", fmt.Errorf(
			"%w: path must be inside root folder %q",
			contracts.ErrInvalidCreateRequest,
			rootFolder,
		)
	}

	return normalized, normalized, nil
}

func (p *secretProvider) mapSecret(secret *v2.Secret) (contracts.Secret, error) {
	versionID := p.secretLatestVersionID(secret)
	if versionID == nil {
		return contracts.Secret{}, fmt.Errorf("corrupted version of secret %q", secret.Path)
	}

	scopedPath, err := p.scopeSecretPath(secret.Path)
	if err != nil {
		return contracts.Secret{}, fmt.Errorf("scope secret path %q: %w", secret.Path, err)
	}

	return contracts.Secret{
		GetPayload: func(ctx context.Context) ([]byte, error) {
			return p.getPayload(ctx, scopedPath)
		},
		Path:        scopedPath,
		FullPath:    secret.Path,
		VersionID:   *versionID,
		Description: secret.GetDescription(),
		Labels:      secretlabels.Metadata{Type: secretlabels.TypeSecret}.Labels(),
	}, nil
}

func (p *secretProvider) secretLatestVersionID(secret *v2.Secret) *string {
	for _, version := range secret.Versions {
		if version.State == v2.VersionState_ENABLED {
			id := strconv.Itoa(int(version.Id))
			return &id
		}
	}

	return nil
}

func (p *secretProvider) resolveSecretPath(path string) string {
	if !p.cfg.RootFolderOmitPrefix {
		return path
	}

	rootFolder := string(p.cfg.RootFolder)
	if rootFolder == "" {
		return path
	}

	trimmedPath := strings.Trim(path, "/")
	if trimmedPath == "" {
		return rootFolder
	}

	if trimmedPath == rootFolder || strings.HasPrefix(trimmedPath, rootFolder+"/") {
		return trimmedPath
	}

	return rootFolder + "/" + trimmedPath
}

func (p *secretProvider) scopeSecretPath(path string) (string, error) {
	trimmedPath := strings.Trim(path, "/")
	if !p.cfg.RootFolderOmitPrefix {
		return trimmedPath, nil
	}

	rootFolder := string(p.cfg.RootFolder)
	if rootFolder == "" {
		return trimmedPath, nil
	}

	if trimmedPath == rootFolder {
		return "", errors.New("path matches root folder")
	}

	prefix := rootFolder + "/"
	if !strings.HasPrefix(trimmedPath, prefix) {
		return "", fmt.Errorf("path is outside root folder %q", rootFolder)
	}

	return strings.TrimPrefix(trimmedPath, prefix), nil
}
