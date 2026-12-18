package cloudru

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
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

const (
	certificatePrefix = "certs-"
	certificateSource = "certificate-manager/"
)

type certificateProvider struct {
	client    *certificateapi.Client
	projectID string
}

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

func (p *certificateProvider) ListSecrets(ctx context.Context) ([]contracts.Secret, error) {
	certificates, err := p.client.ListCertificates(ctx, p.projectID)
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	secrets := make([]contracts.Secret, 0, len(certificates))
	for _, certificate := range certificates {
		if nameErr := validateCertificateName(certificate.Name); nameErr != nil {
			slog.ErrorContext(ctx, "[cloudru] skipping certificate with invalid Docker secret name",
				slog.String("certificate.id", certificate.ID), slog.String("certificate.name", certificate.Name),
				slog.Any("err", nameErr))
			continue
		}
		secret, loadErr := p.loadCertificate(ctx, certificate)
		if loadErr != nil {
			return nil, fmt.Errorf("load certificate %q: %w", certificate.ID, loadErr)
		}
		if secret.VersionID != "" {
			secrets = append(secrets, secret)
		}
	}
	return secrets, nil
}

func (p *certificateProvider) loadCertificate(
	ctx context.Context, certificate certificateapi.Certificate,
) (contracts.Secret, error) {
	if certificate.ID == "" {
		return contracts.Secret{}, errors.New("missing certificate ID")
	}
	versions, err := p.client.ListVersions(ctx, certificate.ID)
	if err != nil {
		return contracts.Secret{}, err
	}
	now := time.Now()
	candidates, err := activeCertificateVersions(versions, now)
	if err != nil {
		return contracts.Secret{}, err
	}
	for _, candidate := range candidates {
		version := candidate.version
		// Some list responses may omit the public PEM. Never request a key during discovery.
		if version.ServerCertificate == "" {
			version, err = p.client.GetVersion(ctx, certificate.ID, candidate.version.ID.String())
			if err != nil {
				return contracts.Secret{}, err
			}
		}
		if err = checkVersion(version, certificate.ID, candidate.version.ID.String()); err != nil {
			return contracts.Secret{}, err
		}
		leaf, _, parseErr := parseCertificateChain(version)
		if parseErr != nil {
			return contracts.Secret{}, parseErr
		}
		if !leaf.NotAfter.After(now) || leaf.NotBefore.After(now) {
			continue
		}
		return mapCertificate(certificate, version, leaf), nil
	}
	return contracts.Secret{}, nil
}

func (p *certificateProvider) GetSecretPayload(ctx context.Context, secret contracts.Secret) ([]byte, error) {
	id, ok := strings.CutPrefix(secret.FullPath, certificateSource)
	if !ok || id == "" {
		return nil, errors.New("missing certificate ID")
	}
	versionID, ok := strings.CutPrefix(secret.VersionID, id+"-")
	number, err := strconv.ParseUint(versionID, 10, 64)
	if !ok || err != nil || number == 0 {
		return nil, errors.New("invalid certificate version ID")
	}
	material, err := p.client.GetMaterial(ctx, id, versionID)
	if err != nil {
		return nil, err
	}
	if err = checkVersion(material.Version, id, versionID); err != nil {
		return nil, err
	}
	return certificateBundle(material, time.Now())
}

func checkVersion(version certificateapi.Version, certificateID, versionID string) error {
	if version.ID.String() != versionID || (version.CertificateID != "" && version.CertificateID != certificateID) {
		return errors.New("certificate material belongs to a different version")
	}
	if !usableCertificateVersion(version) {
		return errors.New("selected certificate version is no longer usable")
	}
	return nil
}

func usableCertificateVersion(version certificateapi.Version) bool {
	return version.Enabled && (version.Status == "VERSION_STATUS_READY" || version.Status == "VERSION_STATUS_WARNING")
}

type certificateCandidate struct {
	id      uint64
	version certificateapi.Version
}

func activeCertificateVersions(versions []certificateapi.Version, now time.Time) ([]certificateCandidate, error) {
	var candidates []certificateCandidate
	for _, version := range versions {
		if !usableCertificateVersion(version) {
			continue
		}
		// ListVersions can omit expiresAt. The leaf's NotAfter is always checked before selection.
		if version.ExpiresAt != "" {
			expiresAt, err := time.Parse(time.RFC3339, version.ExpiresAt)
			if err != nil {
				return nil, fmt.Errorf("parse certificate version expiration: %w", err)
			}
			if !expiresAt.After(now) {
				continue
			}
		}
		id, err := strconv.ParseUint(version.ID.String(), 10, 64)
		if err != nil || id == 0 {
			return nil, errors.New("invalid certificate version ID")
		}
		candidates = append(candidates, certificateCandidate{id: id, version: version})
	}
	slices.SortFunc(candidates, func(a, b certificateCandidate) int { return cmp.Compare(b.id, a.id) })
	return candidates, nil
}

func mapCertificate(
	certificate certificateapi.Certificate, version certificateapi.Version, leaf *x509.Certificate,
) contracts.Secret {
	secret := contracts.Secret{
		Path:        certificatePrefix + strings.ToLower(certificate.Name),
		FullPath:    certificateSource + certificate.ID,
		VersionID:   certificate.ID + "-" + version.ID.String(),
		Description: certificate.Description,
		Labels: map[string]string{
			"type":                   "certificate",
			"certificate.expires_at": leaf.NotAfter.UTC().Format(time.RFC3339),
		},
	}
	if domains := certificateDomains(leaf); len(domains) > 0 {
		secret.Labels["certificate.domains"] = strings.Join(domains, ",")
	}
	return secret
}

// Certificate Manager can return PEM text or its Base64 representation.
func pemBytes(value string) []byte {
	value = strings.TrimSpace(value)
	if value != "" && !strings.HasPrefix(value, "-----BEGIN ") {
		if data, err := base64.StdEncoding.DecodeString(value); err == nil {
			return bytes.TrimSpace(data)
		}
	}
	return []byte(value)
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

func parseCertificateChain(version certificateapi.Version) (*x509.Certificate, []byte, error) {
	fullchain := pemBytes(version.ServerCertificate)
	if len(fullchain) == 0 {
		return nil, nil, errors.New("missing leaf certificate")
	}
	fullchain = append(fullchain, '\n')
	if chain := pemBytes(version.IntermediateCertificate); len(chain) > 0 {
		fullchain = append(fullchain, chain...)
		fullchain = append(fullchain, '\n')
	}
	var leaf *x509.Certificate
	for remaining := bytes.TrimSpace(fullchain); len(remaining) > 0; {
		block, rest := decodeFirstPEM(remaining)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, nil, errors.New("invalid certificate PEM chain")
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse X.509 certificate: %w", err)
		}
		if leaf == nil {
			leaf = parsed
		}
		remaining = bytes.TrimSpace(rest)
	}
	return leaf, fullchain, nil
}

func certificateBundle(material certificateapi.Material, now time.Time) ([]byte, error) {
	leaf, fullchain, err := parseCertificateChain(material.Version)
	if err != nil {
		return nil, err
	}
	if leaf.NotBefore.After(now) || !leaf.NotAfter.After(now) {
		return nil, errors.New("selected certificate is outside its validity period")
	}
	privateKey := pemBytes(material.PrivateKey)
	if key, rest := decodeFirstPEM(privateKey); key == nil || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid certificate/private key pair: expected a single PEM key")
	}
	if _, err = tls.X509KeyPair(fullchain, privateKey); err != nil {
		// Parsing errors are safe; payload/key contents are never included.
		return nil, fmt.Errorf("validate certificate/private key pair: %w", err)
	}
	return append(append(fullchain, privateKey...), '\n'), nil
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
