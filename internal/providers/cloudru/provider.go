package cloudru

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	iamAuthV1 "github.com/cloudru-tech/iam-sdk/api/auth/v1"
	v2 "github.com/cloudru-tech/secret-manager-sdk/api/v2"
	"github.com/swarm-deploy/cloud-secrets/internal/grpcx"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru/certificateapi"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	secretlabels "github.com/swarm-deploy/cloud-secrets/pkg/secret-labels"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/emptypb"

	smssdk "github.com/cloudru-tech/secret-manager-sdk"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

//go:generate mockgen -source=$GOFILE -destination=mocks_test.go -package=cloudru

type secretServiceClient interface {
	// Create creates a Cloud.ru Secret Manager secret.
	Create(context.Context, *v2.CreateSecretRequest, ...grpc.CallOption) (*v2.CreateSecretResponse, error)
	// AddVersion creates a new version of a Secret Manager secret.
	AddVersion(context.Context, *v2.AddVersionRequest, ...grpc.CallOption) (*v2.AddVersionResponse, error)
	// Delete removes a Secret Manager secret.
	Delete(context.Context, *v2.DeleteSecretRequest, ...grpc.CallOption) (*emptypb.Empty, error)
	// Search lists Cloud.ru Secret Manager secrets.
	Search(context.Context, *v2.SearchSecretRequest, ...grpc.CallOption) (*v2.SearchSecretResponse, error)
	// Access reads a Cloud.ru Secret Manager secret payload.
	Access(context.Context, *v2.AccessSecretRequest, ...grpc.CallOption) (*v2.AccessSecretResponse, error)
}

type iamTokenClient interface {
	// GetToken exchanges the configured IAM key and secret for an access token.
	GetToken(context.Context, *iamAuthV1.GetTokenRequest, ...grpc.CallOption) (*iamAuthV1.GetTokenResponse, error)
}

var errCertificateManagerDisabled = errors.New("certificate manager is disabled")

type Provider struct {
	secrets      *secretProvider
	certificates *certificateProvider
}

func NewProvider(ctx context.Context, cfg Config) (*Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	slog.InfoContext(ctx, "[cloudru] resolving endpoints")

	if err := cfg.resolveEndpoints(ctx); err != nil {
		return nil, fmt.Errorf("resolve endpoints: %w", err)
	}

	slog.InfoContext(ctx, "[cloudru] endpoints resolved")

	return initProviders(cfg)
}

func (p *Provider) CreateSecret(ctx context.Context, req contracts.CreateSecretRequest) (contracts.Secret, error) {
	return p.secrets.CreateSecret(ctx, req)
}

// CreateCertificate imports a certificate and its private key into the configured project.
func (p *Provider) CreateCertificate(
	ctx context.Context, name string, data certificateapi.PEM,
) (certificateapi.Certificate, error) {
	if p.certificates == nil {
		return certificateapi.Certificate{}, errCertificateManagerDisabled
	}
	return p.certificates.client.ImportCertificate(ctx, p.certificates.projectID, name, data)
}

// CreateCertificateVersion adds an enabled version to an imported certificate.
func (p *Provider) CreateCertificateVersion(
	ctx context.Context, certificateID string, data certificateapi.PEM,
) (certificateapi.Version, error) {
	if p.certificates == nil {
		return certificateapi.Version{}, errCertificateManagerDisabled
	}
	return p.certificates.client.CreateVersion(ctx, certificateID, data)
}

// DeleteCertificate removes the specified certificate from Certificate Manager.
func (p *Provider) DeleteCertificate(ctx context.Context, certificateID string) error {
	if p.certificates == nil {
		return errCertificateManagerDisabled
	}
	return p.certificates.client.DeleteCertificate(ctx, certificateID)
}

func (p *Provider) ListSecrets(ctx context.Context) (map[string]contracts.Secret, error) {
	secrets, err := p.secrets.ListSecrets(ctx)
	if err != nil {
		return nil, err
	}
	if p.certificates == nil {
		return secrets, nil
	}
	certificates, err := p.certificates.ListSecrets(ctx)
	if err != nil {
		return nil, err
	}
	for _, secret := range certificates {
		// Guard against overwriting a map entry. The synchronizer checks final Docker names.
		if existing, exists := secrets[secret.Path]; exists {
			return nil, fmt.Errorf("certificate secret name collision at %q between %q and %q",
				secret.Path, existing.FullPath, secret.FullPath)
		}
		secrets[secret.Path] = secret
	}
	return secrets, nil
}

func (p *Provider) GetSecretPayload(ctx context.Context, secret contracts.Secret) ([]byte, error) {
	if secretlabels.Type(secret.Labels[secretlabels.TypeLabel]) == secretlabels.TypeCertificate {
		if p.certificates == nil {
			return nil, errCertificateManagerDisabled
		}
		return p.certificates.GetSecretPayload(ctx, secret)
	}
	return p.secrets.GetSecretPayload(ctx, secret.Path)
}

func (p *Provider) Definition() contracts.ProviderDefinition {
	return contracts.ProviderDefinition{
		// swarm-deploy uses this name to identify the secret creation backend.
		Name: "Cloud.ru Secret Manager",
		Links: contracts.Links{
			Doc:     "https://cloud.ru/docs/scsm/ug/index",
			Manager: "https://console.cloud.ru/spa/secret-manager/list?projectId=" + url.QueryEscape(p.secrets.cfg.ProjectID),
		},
	}
}

func (cfg *Config) resolveEndpoints(ctx context.Context) error {
	discoverCertificate := cfg.CertificateManager.Enabled && cfg.CertificateManager.Address == ""
	if discoverCertificate {
		cfg.CertificateManager.Address = certificateapi.DefaultAddress
	}
	if cfg.IAM.Address != "" && cfg.CSM.Address != "" {
		return nil
	}

	discoveryURL := EndpointsURI
	if cfg.DiscoveryURL != "" {
		var u *url.URL
		u, err := url.Parse(cfg.DiscoveryURL)
		if err != nil {
			return fmt.Errorf("parse discovery URL: %w", err)
		}

		if u.Scheme != "https" && u.Scheme != "http" {
			return fmt.Errorf("invalid scheme in discovery URL, expected http or https, got %s", u.Scheme)
		}

		discoveryURL = cfg.DiscoveryURL
	}

	endpoints, err := getEndpoints(ctx, discoveryURL)
	if err != nil {
		return fmt.Errorf("get endpoints: %w", err)
	}

	smEndpoint := endpoints.Get("secret-manager")
	if smEndpoint == nil {
		return errors.New("secret-manager API is not available")
	}

	iamEndpoint := endpoints.Get("iam")
	if iamEndpoint == nil {
		return errors.New("iam API is not available")
	}

	cfg.CSM.Address = smEndpoint.Address
	cfg.IAM.Address = iamEndpoint.Address
	if cmEndpoint := endpoints.Get("certificate-manager"); cmEndpoint != nil &&
		discoverCertificate {
		cfg.CertificateManager.Address = cmEndpoint.Address
	}

	return nil
}

const (
	keepaliveTime          = time.Second * 30
	keepaliveTimeout       = time.Second * 5
	certificateHTTPTimeout = 30 * time.Second
)

func initProviders(cfg Config) (*Provider, error) {
	iamConn, err := grpc.NewClient(
		cfg.IAM.Address,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13})),
		grpcx.WithUserAgent(),
	)
	if err != nil {
		return nil, fmt.Errorf("create iam grpc client: %w", err)
	}

	iamClient := iamAuthV1.NewAuthServiceClient(iamConn)

	interceptor := iamInterceptor{
		iamClient:    iamClient,
		accessKey:    cfg.IAM.ClientID,
		accessSecret: cfg.IAM.ClientSecret,
	}

	smsClient, err := smssdk.New(&smssdk.Config{Host: cfg.CSM.Address},
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                keepaliveTime,
			Timeout:             keepaliveTimeout,
			PermitWithoutStream: false,
		}),
		grpcx.WithUserAgent(),
		grpc.WithUnaryInterceptor(interceptor.intercept()),
	)
	if err != nil {
		return nil, fmt.Errorf("init secret manager client: %w", err)
	}

	p := &Provider{secrets: &secretProvider{cfg: cfg, secretService: smsClient.V2.SecretService}}
	if cfg.CertificateManager.Enabled {
		cmClient, cmErr := certificateapi.NewClient(cfg.CertificateManager.Address,
			&http.Client{Timeout: certificateHTTPTimeout}, interceptor.getOrCreateToken)
		if cmErr != nil {
			return nil, cmErr
		}
		p.certificates = &certificateProvider{client: cmClient, projectID: cfg.ProjectID}
	}

	return p, nil
}
