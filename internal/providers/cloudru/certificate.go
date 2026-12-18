package cloudru

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/swarm-deploy/cloud-secrets/internal/providers/cloudru/certificateapi"
	"github.com/swarm-deploy/cloud-secrets/internal/providers/contracts"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
)

const certificatePrefix = "certs-"

// The prefix already starts with a letter. Swarm also requires an alphanumeric last character.
var certificateNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]*[A-Za-z0-9]$`)

func validateCertificateName(name string) error {
	if len(certificatePrefix)+len(name) > secretname.MaxLength {
		return fmt.Errorf("secret name exceeds %d bytes including %q", secretname.MaxLength, certificatePrefix)
	}
	if !certificateNamePattern.MatchString(name) {
		return errors.New("expected [A-Za-z0-9._-] ending in a letter or digit")
	}
	return nil
}

func (p *Provider) addCertificates(ctx context.Context, secrets map[string]contracts.Secret) error {
	certificates, err := p.certificateManager.ListCertificates(ctx, p.cfg.ProjectID)
	if err != nil {
		return fmt.Errorf("list certificates: %w", err)
	}
	payloads := make(map[string][]byte, len(certificates))
	for _, certificate := range certificates {
		if nameErr := validateCertificateName(certificate.Name); nameErr != nil {
			slog.ErrorContext(ctx, "[cloudru] skipping certificate with invalid Docker secret name",
				slog.String("certificate.id", certificate.ID), slog.String("certificate.name", certificate.Name),
				slog.Any("err", nameErr))
			continue
		}
		secret, value, loadErr := p.loadCertificate(ctx, certificate)
		if loadErr != nil {
			return fmt.Errorf("load certificate %q: %w", certificate.ID, loadErr)
		}
		if value == nil {
			continue
		}
		// Guard against overwriting a map entry. The synchronizer checks final Docker names.
		if existing, exists := secrets[secret.Path]; exists {
			return fmt.Errorf("certificate secret name collision at %q between %q and %q",
				secret.Path, existing.FullPath, secret.FullPath)
		}
		secrets[secret.Path] = secret
		payloads[secret.Path] = value
	}
	// Publish only validated bundles from a successful listing.
	p.certificateMu.Lock()
	p.certificatePayloads = payloads
	p.certificateMu.Unlock()
	return nil
}

func (p *Provider) loadCertificate(
	ctx context.Context, certificate certificateapi.Certificate,
) (contracts.Secret, []byte, error) {
	if certificate.ID == "" {
		return contracts.Secret{}, nil, errors.New("missing certificate ID")
	}
	versions, err := p.certificateManager.ListVersions(ctx, certificate.ID)
	if err != nil {
		return contracts.Secret{}, nil, err
	}
	candidates, err := activeCertificateVersions(versions, time.Now())
	if err != nil {
		return contracts.Secret{}, nil, err
	}
	for _, id := range candidates {
		versionID := strconv.FormatUint(id, 10)
		material, getErr := p.certificateManager.GetMaterial(ctx, certificate.ID, versionID)
		if getErr != nil {
			return contracts.Secret{}, nil, getErr
		}
		if material.Version.ID.String() != versionID ||
			(material.Version.CertificateID != "" && material.Version.CertificateID != certificate.ID) {
			return contracts.Secret{}, nil, errors.New("certificate material belongs to a different version")
		}
		if !usableCertificateVersion(material.Version) {
			return contracts.Secret{}, nil, errors.New("selected certificate version is no longer usable")
		}
		// Only the leaf gives us NotBefore. Try an older version if this one is outside its validity period.
		secret, value, mapErr := mapCertificate(certificate, material, time.Now())
		if mapErr != nil || value != nil {
			return secret, value, mapErr
		}
	}
	return contracts.Secret{}, nil, nil
}

func usableCertificateVersion(version certificateapi.Version) bool {
	return version.Enabled && (version.Status == "VERSION_STATUS_READY" || version.Status == "VERSION_STATUS_WARNING")
}

func activeCertificateVersions(versions []certificateapi.Version, now time.Time) ([]uint64, error) {
	var ids []uint64
	for _, version := range versions {
		if !usableCertificateVersion(version) {
			continue
		}
		expiresAt, err := time.Parse(time.RFC3339, version.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse certificate version expiration: %w", err)
		}
		if !expiresAt.After(now) {
			continue
		}
		id, err := strconv.ParseUint(version.ID.String(), 10, 64)
		if err != nil || id == 0 {
			return nil, errors.New("invalid certificate version ID")
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	slices.Reverse(ids)
	return ids, nil
}

func mapCertificate(
	certificate certificateapi.Certificate, material certificateapi.Material, now time.Time,
) (contracts.Secret, []byte, error) {
	server := strings.TrimSpace(material.Version.ServerCertificate)
	if server == "" {
		return contracts.Secret{}, nil, errors.New("missing leaf certificate")
	}
	fullchain := server + "\n"
	if chain := strings.TrimSpace(material.Version.IntermediateCertificate); chain != "" {
		fullchain += chain + "\n"
	}
	key := strings.TrimSpace(material.PrivateKey)
	leaf, err := validateCertificateMaterial([]byte(fullchain), []byte(key))
	if err != nil {
		return contracts.Secret{}, nil, err
	}
	if !leaf.NotAfter.After(now) || leaf.NotBefore.After(now) {
		return contracts.Secret{}, nil, nil
	}
	secret := contracts.Secret{
		Path:        certificatePrefix + strings.ToLower(certificate.Name),
		FullPath:    "certificate-manager/" + certificate.ID,
		VersionID:   certificate.ID + "-" + material.Version.ID.String(),
		Description: certificate.Description,
		Labels: map[string]string{
			"type":                   "certificate",
			"certificate.expires_at": leaf.NotAfter.UTC().Format(time.RFC3339),
		},
	}
	if domains := certificateDomains(leaf); len(domains) > 0 {
		secret.Labels["certificate.domains"] = strings.Join(domains, ",")
	}
	return secret, []byte(fullchain + key + "\n"), nil
}

// pem.Decode searches for the next valid block and can silently skip a broken one.
func decodeFirstPEM(data []byte) (*pem.Block, []byte) {
	begin := []byte("-----BEGIN ")
	block, rest := pem.Decode(data)
	if block == nil || !bytes.HasPrefix(data, begin) || bytes.Count(data[:len(data)-len(rest)], begin) != 1 {
		return nil, data
	}
	return block, rest
}

func validateCertificateMaterial(fullchain, privateKey []byte) (*x509.Certificate, error) {
	var leaf *x509.Certificate
	for remaining := bytes.TrimSpace(fullchain); len(remaining) > 0; {
		block, rest := decodeFirstPEM(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid certificate PEM chain")
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse X.509 certificate: %w", err)
		}
		if leaf == nil {
			leaf = parsed
		}
		remaining = bytes.TrimSpace(rest)
	}
	if key, rest := decodeFirstPEM(privateKey); key == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid certificate/private key pair: expected a single PEM key")
	}
	if _, err := tls.X509KeyPair(fullchain, privateKey); err != nil {
		// Parsing errors are safe; payload/key contents are never included.
		return nil, fmt.Errorf("validate certificate/private key pair: %w", err)
	}
	return leaf, nil
}

func certificateDomains(leaf *x509.Certificate) []string {
	domains := slices.Clone(leaf.DNSNames)
	if len(domains) == 0 && leaf.Subject.CommonName != "" {
		domains = []string{leaf.Subject.CommonName}
	}
	for i, domain := range domains {
		domains[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	}
	slices.Sort(domains)
	domains = slices.Compact(domains)
	return slices.DeleteFunc(domains, func(domain string) bool { return domain == "" })
}
