// Package secretlabels defines the Docker secret labels shared by cloud-secrets
// and its consumers. It never needs the secret payload.
package secretlabels

import (
	"errors"
	"strings"
	"time"
)

const (
	ManagedLabel            = "cloud-secrets.secret.managed"
	LogicalPathLabel        = "logical_path"
	ExternalPathLabel       = "external_path"
	ExternalVersionIDLabel  = "external_version_id"
	DescriptionLabel        = "description"
	TypeLabel               = "type"
	ExpiresAtLabel          = "expires_at"
	CertificateDomainsLabel = "certificate.domains"
)

// Type identifies the payload kind. Readers must tolerate new values.
type Type string

const (
	TypeSecret      Type = "secret"
	TypeCertificate Type = "certificate"
)

// Metadata describes one physical Docker secret.
type Metadata struct {
	// Managed indicates ownership by cloud-secrets.
	Managed bool
	// LogicalPath is the stable Docker name shared by all versions.
	LogicalPath string
	// ExternalPath identifies the object in its provider.
	ExternalPath string
	// ExternalVersionID is opaque and independent of Docker's version index.
	ExternalVersionID string
	// Description can also be present on manually created secrets.
	Description string
	// Type is the payload kind.
	Type Type
	// ExpiresAt is the optional expiration time for any kind of secret.
	ExpiresAt *time.Time
	// Certificate holds certificate-specific metadata when applicable.
	Certificate *Certificate
}

// Certificate describes a certificate without exposing its key or PEM.
type Certificate struct {
	// Domains contains DNS names in provider order.
	Domains []string
}

// Parse reads known keys without modifying labels. An invalid expiration
// returns the remaining metadata and an error without the raw label value.
func Parse(labels map[string]string) (Metadata, error) {
	m := Metadata{
		Managed:           labels[ManagedLabel] == "true",
		LogicalPath:       labels[LogicalPathLabel],
		ExternalPath:      labels[ExternalPathLabel],
		ExternalVersionID: labels[ExternalVersionIDLabel],
		Description:       labels[DescriptionLabel],
		Type:              Type(labels[TypeLabel]),
	}
	if m.Managed && m.Type == "" {
		m.Type = TypeSecret
	}
	if m.Type == TypeCertificate {
		m.Certificate = &Certificate{}
		if domains := labels[CertificateDomainsLabel]; domains != "" {
			m.Certificate.Domains = strings.Split(domains, ",")
		}
	}
	if raw, ok := labels[ExpiresAtLabel]; ok {
		expires, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return m, errors.New("invalid expires_at label: expected RFC3339")
		}
		utc := expires.UTC()
		m.ExpiresAt = &utc
	}
	return m, nil
}

// IsParent reports whether name is the managed logical secret itself,
// excluding temporary versions created during rotation.
func (m Metadata) IsParent(name string) bool {
	return m.Managed && m.LogicalPath != "" && m.LogicalPath == name
}

// Labels encodes known fields into a new map. Managed secrets always carry
// the five reconciliation labels, including an empty description or path.
func (m Metadata) Labels() map[string]string {
	labels := make(map[string]string)
	if m.Managed {
		labels[ManagedLabel] = "true"
	}
	if m.Managed || m.LogicalPath != "" {
		labels[LogicalPathLabel] = m.LogicalPath
	}
	if m.Managed || m.ExternalPath != "" {
		labels[ExternalPathLabel] = m.ExternalPath
	}
	if m.Managed || m.ExternalVersionID != "" {
		labels[ExternalVersionIDLabel] = m.ExternalVersionID
	}
	if m.Managed || m.Description != "" {
		labels[DescriptionLabel] = m.Description
	}
	if m.Type != "" {
		labels[TypeLabel] = string(m.Type)
	}
	if m.ExpiresAt != nil {
		labels[ExpiresAtLabel] = m.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	if m.Type == TypeCertificate && m.Certificate != nil && len(m.Certificate.Domains) > 0 {
		labels[CertificateDomainsLabel] = strings.Join(m.Certificate.Domains, ",")
	}
	return labels
}
