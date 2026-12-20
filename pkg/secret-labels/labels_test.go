package secretlabels

import (
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	t.Parallel()
	expires := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tt := range []struct {
		name    string
		labels  map[string]string
		want    Metadata
		invalid bool
	}{
		{name: "no labels"},
		{
			name:   "manual",
			labels: map[string]string{"description": "db", "cloud-secrets.secret.managed": "false"},
			want:   Metadata{Description: "db"},
		},
		{
			name:   "legacy",
			labels: map[string]string{"cloud-secrets.secret.managed": "true", "logical_path": "db", "external_path": ""},
			want:   Metadata{Managed: true, LogicalPath: "db", Type: TypeSecret},
		},
		{
			name: "future type with expiration",
			labels: map[string]string{
				"cloud-secrets.secret.managed": "true", "type": "token",
				"expires_at": "2030-01-02T06:04:05+03:00", "new": "ignored",
			},
			want: Metadata{Managed: true, Type: "token", ExpiresAt: &expires},
		},
		{
			name:   "certificate without domains",
			labels: map[string]string{"cloud-secrets.secret.managed": "true", "type": "certificate"},
			want:   Metadata{Managed: true, Type: TypeCertificate, Certificate: &Certificate{}},
		},
		{
			name: "bad expiration",
			labels: map[string]string{
				"cloud-secrets.secret.managed": "true", "external_version_id": "opaque",
				"type": "certificate", "certificate.domains": "a,b", "expires_at": "bad-value",
			},
			want: Metadata{
				Managed: true, ExternalVersionID: "opaque", Type: TypeCertificate,
				Certificate: &Certificate{Domains: []string{"a", "b"}},
			},
			invalid: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			original := maps.Clone(tt.labels)
			got, err := Parse(tt.labels)
			if (err != nil) != tt.invalid || !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Parse() = %+v, %v, want %+v (invalid=%t)", got, err, tt.want, tt.invalid)
			}
			if err != nil && strings.Contains(err.Error(), "bad-value") {
				t.Fatal("error contains raw input")
			}
			if !maps.Equal(original, tt.labels) {
				t.Fatal("Parse modified labels")
			}
		})
	}
}

func TestCertificateRoundTrip(t *testing.T) {
	t.Parallel()
	expires := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	meta := Metadata{
		Managed: true, LogicalPath: "certs-web", ExternalPath: "certificate-manager/a", ExternalVersionID: "a-4",
		Description: "TLS", Type: TypeCertificate, ExpiresAt: &expires, Certificate: &Certificate{Domains: []string{"a.test", "b.test"}},
	}
	want := map[string]string{
		"cloud-secrets.secret.managed": "true", "logical_path": "certs-web", "external_path": "certificate-manager/a",
		"external_version_id": "a-4", "description": "TLS", "type": "certificate",
		"expires_at": "2030-01-02T03:04:05Z", "certificate.domains": "a.test,b.test",
	}
	labels := meta.Labels()
	if !maps.Equal(labels, want) {
		t.Fatalf("Labels() = %v, want %v", labels, want)
	}
	got, err := Parse(labels)
	if err != nil || !reflect.DeepEqual(got, meta) {
		t.Fatalf("round trip = %+v, %v", got, err)
	}
	if !got.IsParent("certs-web") || got.IsParent("certs-web-a-4") ||
		(Metadata{LogicalPath: "certs-web"}).IsParent("certs-web") || (Metadata{Managed: true}).IsParent("") {
		t.Fatal("only the managed logical secret should match")
	}
}

func TestExpirationPrecision(t *testing.T) {
	t.Parallel()
	const raw = "2030-01-02T03:04:05.987654321Z"
	meta, err := Parse(map[string]string{ExpiresAtLabel: raw})
	if err != nil {
		t.Fatal(err)
	}
	if got := meta.Labels()[ExpiresAtLabel]; got != raw {
		t.Fatalf("expires_at = %q, want %q", got, raw)
	}
}
