// Package certificateapi implements the Cloud.ru Certificate Manager API used by cloud-secrets.
package certificateapi

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// DefaultAddress is the public HTTP endpoint documented by Cloud.ru.
const DefaultAddress = "https://certificatemanager.api.cloud.ru"

// Certificate contains the metadata required to synchronize one certificate.
type Certificate struct {
	// ID identifies the certificate within the project.
	ID string `json:"id"`
	// Name is the display name configured in Certificate Manager.
	Name string `json:"name"`
	// Description is the certificate's human-readable description.
	Description string `json:"description"`
}

// Version contains the small subset of version fields needed for synchronization.
type Version struct {
	// ID accepts both JSON numbers and protobuf JSON decimal strings.
	ID json.Number `json:"id"`
	// CertificateID identifies the owning certificate.
	CertificateID string `json:"certificateId"`
	// Enabled indicates whether this version may be used.
	Enabled bool `json:"enabled"`
	// Status indicates readiness of the certificate payload.
	Status string `json:"status"`
	// ExpiresAt is the API's expiration timestamp used to select usable versions.
	ExpiresAt string `json:"expiresAt"`
	// ServerCertificate is the leaf certificate in PEM form.
	ServerCertificate string `json:"serverCertificate"`
	// IntermediateCertificate is the intermediate certificate chain in PEM form.
	IntermediateCertificate string `json:"intermediateCertificate"`
}

// UnmarshalJSON supports both the OpenAPI names and the original protobuf field names.
func (v *Version) UnmarshalJSON(data []byte) error {
	type plain Version
	wire := struct {
		*plain
		// CertificateID is the owning certificate ID in protobuf JSON.
		CertificateID string `json:"certificate_id"`
		// ExpiresAt is the version expiration in protobuf JSON.
		ExpiresAt string `json:"expires_at"`
		// ServerCertificate is the leaf PEM in protobuf JSON.
		ServerCertificate string `json:"server_certificate"`
		// IntermediateCertificate is the chain in protobuf JSON.
		IntermediateCertificate string `json:"intermediate_certificate"`
	}{plain: (*plain)(v)}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	v.CertificateID = cmp.Or(v.CertificateID, wire.CertificateID)
	v.ExpiresAt = cmp.Or(v.ExpiresAt, wire.ExpiresAt)
	v.ServerCertificate = cmp.Or(v.ServerCertificate, wire.ServerCertificate)
	v.IntermediateCertificate = cmp.Or(v.IntermediateCertificate, wire.IntermediateCertificate)
	return nil
}

// Material is the response for an explicitly selected version and its private key.
type Material struct {
	// PrivateKey is the private key in PEM form.
	PrivateKey string `json:"privateKey"` // #nosec G117 -- Required by the Certificate Manager response schema.
	// Version describes the version to which PrivateKey belongs.
	Version Version `json:"version"`
}

// PEM contains raw PEM blocks. The JSON encoder Base64-encodes each field for Cloud.ru.
type PEM struct {
	// ServerCertificate is the leaf certificate.
	ServerCertificate []byte `json:"serverCertificate"`
	// IntermediateCertificate is the optional issuer chain.
	IntermediateCertificate []byte `json:"intermediateCertificate,omitempty"`
	// PrivateKey is the matching private key.
	PrivateKey []byte `json:"privateKey"` // #nosec G117 -- Required by the Certificate Manager import API.
}

// Client is a small handwritten HTTP client, sharing the provider's IAM token cache.
type Client struct {
	address string
	http    *http.Client
	token   func(context.Context) (string, error)
}

// NewClient constructs a client with mandatory HTTP transport and token acquisition.
func NewClient(address string, httpClient *http.Client, token func(context.Context) (string, error)) (*Client, error) {
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") {
		return nil, errors.New("invalid Certificate Manager HTTP address")
	}
	return &Client{address: strings.TrimRight(address, "/"), http: httpClient, token: token}, nil
}

// ImportCertificate creates an imported certificate in the given project.
func (c *Client) ImportCertificate(ctx context.Context, projectID, name string, data PEM) (Certificate, error) {
	body := struct {
		// ProjectID is the target Cloud.ru project.
		ProjectID string `json:"projectId"`
		// Name is the display name for the imported certificate.
		Name string `json:"name"`
		PEM
	}{ProjectID: projectID, Name: name, PEM: data}
	var cert Certificate
	err := c.request(ctx, http.MethodPost, "/v1/certificate", body, &cert)
	return cert, err
}

// CreateVersion adds an enabled version to an imported certificate.
func (c *Client) CreateVersion(ctx context.Context, certificateID string, data PEM) (Version, error) {
	body := struct {
		// Enabled activates the new version on creation.
		Enabled bool `json:"enabled"`
		PEM
	}{Enabled: true, PEM: data}
	var version Version
	path := "/v1/certificate/" + url.PathEscape(certificateID) + "/version"
	err := c.request(ctx, http.MethodPost, path, body, &version)
	return version, err
}

// DeleteCertificate removes a certificate by ID without forcing removal of an in-use certificate.
func (c *Client) DeleteCertificate(ctx context.Context, certificateID string) error {
	return c.request(ctx, http.MethodDelete, "/v1/certificate/"+url.PathEscape(certificateID), nil, nil)
}

// ListCertificates lists all active certificates; this API has no pagination.
func (c *Client) ListCertificates(ctx context.Context, projectID string) ([]Certificate, error) {
	var response struct {
		// Certificates contains all certificates matching the query.
		Certificates []Certificate `json:"certificates"`
	}
	query := url.Values{"projectId": {projectID}, "state": {"CERTIFICATE_STATE_ACTIVE"}}
	if err := c.get(ctx, "/v1/certificate", query, &response); err != nil {
		return nil, err
	}
	return response.Certificates, nil
}

// ListVersions reads every page of versions for a certificate.
func (c *Client) ListVersions(ctx context.Context, certificateID string) ([]Version, error) {
	var versions []Version
	seen := make(map[string]bool)
	pageToken := ""
	for {
		var response struct {
			// Versions contains the current page of certificate versions.
			Versions []Version `json:"versions"`
			// NextPageToken identifies the next page, or is empty for the final page.
			NextPageToken string `json:"nextPageToken"`
			// ProtoNextPageToken is the same cursor under its original protobuf name.
			ProtoNextPageToken string `json:"next_page_token"`
		}
		query := url.Values{"pageSize": {"100"}, "pageToken": {pageToken}}
		if err := c.get(ctx, "/v1/certificate/"+url.PathEscape(certificateID)+"/versions", query, &response); err != nil {
			return nil, err
		}
		versions = append(versions, response.Versions...)
		pageToken = cmp.Or(response.NextPageToken, response.ProtoNextPageToken)
		if pageToken == "" {
			return versions, nil
		}
		if seen[pageToken] {
			return nil, errors.New("Certificate Manager repeated a pagination token")
		}
		seen[pageToken] = true
	}
}

// GetVersion retrieves a single public version without requesting its private key.
func (c *Client) GetVersion(ctx context.Context, certificateID, versionID string) (Version, error) {
	var version Version
	path := "/v1/certificate/" + url.PathEscape(certificateID) + "/version/" + url.PathEscape(versionID)
	err := c.get(ctx, path, nil, &version)
	return version, err
}

// GetMaterial fetches the key and certificate for the exact selected version, never version zero/latest.
func (c *Client) GetMaterial(ctx context.Context, certificateID, versionID string) (Material, error) {
	var response struct {
		Material
		// ProtoPrivateKey is the private key under its original protobuf name.
		ProtoPrivateKey string `json:"private_key"` // #nosec G117 -- Required by the Certificate Manager response schema.
	}
	path := "/v1/certificate/" + url.PathEscape(certificateID) + "/version/" + url.PathEscape(versionID) + ":private_key"
	err := c.get(ctx, path, nil, &response)
	response.PrivateKey = cmp.Or(response.PrivateKey, response.ProtoPrivateKey)
	return response.Material, err
}

func (c *Client) get(ctx context.Context, path string, query url.Values, response any) error {
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return c.request(ctx, http.MethodGet, path, nil, response)
}

func (c *Client) request(ctx context.Context, method, path string, body, response any) error {
	token, err := c.token(ctx)
	if err != nil {
		return fmt.Errorf("get IAM token for Certificate Manager: %w", err)
	}
	var data bytes.Buffer
	if body != nil {
		if err = json.NewEncoder(&data).Encode(body); err != nil {
			return fmt.Errorf("encode Certificate Manager request: %w", err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.address+path, &data)
	if err != nil {
		return fmt.Errorf("construct Certificate Manager request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req) // #nosec G704 -- Configured endpoint with escaped path segments and query parameters.
	if err != nil {
		return fmt.Errorf("request Certificate Manager: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices ||
		(method == http.MethodGet && resp.StatusCode != http.StatusOK) {
		// API error bodies may contain sensitive certificate material; do not include them.
		return fmt.Errorf("Certificate Manager returned HTTP %d", resp.StatusCode)
	}
	if response == nil {
		return nil
	}
	if err = json.NewDecoder(resp.Body).Decode(response); err != nil {
		return fmt.Errorf("decode Certificate Manager response: %w", err)
	}
	return nil
}
