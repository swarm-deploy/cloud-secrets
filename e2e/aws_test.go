package e2e

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/containerd/errdefs"
	"github.com/google/uuid"
	"github.com/moby/moby/api/types/swarm"
	dock "github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/engine"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	provideraws "github.com/swarm-deploy/cloud-secrets/internal/providers/aws"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	syncer "github.com/swarm-deploy/cloud-secrets/internal/sync"
	"github.com/swarm-deploy/dockertester"
)

// TestAWSLive is deliberately separate from CS_E2E: ordinary CI must not write to AWS.
// This first scenario checks live metadata and payloads; Swarm scenarios are separate.
func TestAWSLive(t *testing.T) {
	if os.Getenv("CS_AWS_E2E") != "1" {
		t.Skip("set CS_AWS_E2E=1 to run disposable AWS tests")
	}
	require.Equal(t, "cloud-secrets-e2e", os.Getenv("AWS_PROFILE"), "dedicated profile required")
	ledgerPath := os.Getenv("CS_AWS_E2E_ARN_LEDGER")
	require.True(t, filepath.IsAbs(ledgerPath), "absolute path to a new private ARN ledger is required")
	ledger, ledgerErr := os.OpenFile(ledgerPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	require.NoError(t, ledgerErr, "create private ARN ledger")
	require.NoError(t, ledger.Close())
	namesLedger, namesErr := os.OpenFile(ledgerPath+".names", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	require.NoError(t, namesErr, "create private name ledger")
	require.NoError(t, namesLedger.Close())
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SECRETS_MANAGER", "AWS_ENDPOINT_URL_STS"} {
		if os.Getenv(key) != "" {
			t.Fatalf("credential or endpoint override is not allowed: %s", key)
		}
	}
	accountBytes, err := os.ReadFile(os.Getenv("CS_AWS_E2E_ACCOUNT_FILE"))
	require.NoError(t, err, "read pinned test account")
	account := strings.TrimSpace(string(accountBytes))
	require.Len(t, account, 12)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Minute)
	defer cancel()
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion("eu-north-1"))
	if err != nil {
		t.Fatal("load AWS configuration failed")
	}
	identity, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatal("STS identity check failed")
	}
	if account != sdkaws.ToString(identity.Account) {
		t.Fatal("identity differs from pinned test account")
	}
	if !strings.Contains(strings.ToLower(sdkaws.ToString(identity.Arn)), "cloud-secrets-e2e") {
		t.Fatal("unexpected test principal")
	}
	docker, err := dock.New(dock.FromEnv, dock.WithAPIVersionFromEnv())
	require.NoError(t, err)
	t.Cleanup(func() { _ = docker.Close() })
	info, err := docker.Info(ctx, dock.InfoOptions{})
	require.NoError(t, err)
	require.True(t, info.Info.Swarm.ControlAvailable)
	require.Equal(t, 1, info.Info.Swarm.Nodes)
	require.NotEmpty(t, os.Getenv("CS_AWS_E2E_SWARM_NODE"))
	require.Equal(t, os.Getenv("CS_AWS_E2E_SWARM_NODE"), info.Info.Swarm.NodeID, "unexpected Swarm node")
	// Cleanup covers all managed secrets in this Swarm, including other prefixes.
	existing, err := docker.SecretList(ctx, dock.SecretListOptions{})
	require.NoError(t, err)
	for _, item := range existing.Items {
		require.NotEqual(t, "true", item.Spec.Labels["cloud-secrets.secret.managed"], "AWS E2E requires a Swarm without managed secrets")
	}
	client := secretsmanager.NewFromConfig(cfg)
	prefix := "cloud-secrets-e2e/" + uuid.NewString() + "/"

	for _, tc := range []struct {
		name     string
		value    []byte
		binary   bool
		tag      string
		expected map[string][]byte
	}{
		{name: "text", value: []byte("synthetic-text"), expected: map[string][]byte{"": []byte("synthetic-text")}},
		{name: "binary", value: []byte{0, 0xff, 0x80, 1}, binary: true, expected: map[string][]byte{"": {0, 0xff, 0x80, 1}}},
		{name: "json", value: []byte(`{"password":"synthetic","count":3}`), expected: map[string][]byte{"": []byte(`{"password":"synthetic","count":3}`)}},
		{name: "one-field", value: []byte(`{"password":"synthetic"}`), tag: "password", expected: map[string][]byte{"-password": []byte("synthetic")}},
		{name: "selected", value: []byte(`{"username":"synthetic-user","password":"synthetic-pass","extra":"synthetic-extra"}`), tag: "username password", expected: map[string][]byte{"-username": []byte("synthetic-user"), "-password": []byte("synthetic-pass")}},
		{name: "all", value: []byte(`{"password":"synthetic","count":3}`), tag: "@all", expected: map[string][]byte{"-password": []byte("synthetic"), "-count": []byte("3")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := prefix + tc.name + "/"
			logical := "aws-e2e-" + strings.ReplaceAll(uuid.NewString(), "-", "")
			name := scope + logical
			provider, providerErr := provideraws.NewProvider(ctx, provideraws.Config{Region: cfg.Region, SecretPrefix: scope, SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash})
			require.NoError(t, providerErr)
			group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_e2e"})
			synchronizer := syncer.NewSynchronizer(engine.NewDockerClient(docker, group.Docker), provider, group.Secrets, false, secretname.FolderDelimiterDash)
			var ids []string
			in := &secretsmanager.CreateSecretInput{Name: sdkaws.String(name)}
			if tc.binary {
				in.SecretBinary = tc.value
			} else {
				in.SecretString = sdkaws.String(string(tc.value))
			}
			if tc.tag != "" {
				in.Tags = []types.Tag{{Key: sdkaws.String("cloud-secrets.extract"), Value: sdkaws.String(tc.tag)}}
			}
			recordAWSName(t, name)
			created, createErr := client.CreateSecret(ctx, in)
			if createErr != nil {
				t.Fatal("create synthetic secret failed")
			}
			arn := sdkaws.ToString(created.ARN)
			t.Cleanup(func() { cleanupAWSSecret(t, client, arn, account, cfg.Region, name) })
			if recordErr := recordAWSARN(arn); recordErr != nil {
				t.Error("could not record test resource identifier")
			}
			require.True(t, awsOwnedARN(arn, account, cfg.Region, name), "created resource identity mismatch")
			t.Cleanup(func() { cleanupAWSSwarmSecrets(t, docker, ids) })
			original := sdkaws.ToString(created.VersionId)
			require.NotEmpty(t, original)
			versions := map[string]bool{original: true}
			capture := awsCapture(t, docker, name, logical, versions, &ids)
			deadline := time.Now().Add(6 * time.Minute)
			for {
				values, listErr := provider.ListSecrets(ctx)
				ready := listErr == nil
				for suffix := range tc.expected {
					if _, ok := values[logical+suffix]; !ok {
						ready = false
					}
				}
				if ready {
					_, syncErr := synchronizer.Sync(ctx)
					capture(ctx)
					listed, listDockerErr := docker.SecretList(ctx, dock.SecretListOptions{})
					matched := map[string]string{}
					if listDockerErr == nil {
						for _, item := range listed.Items {
							for suffix := range tc.expected {
								if item.Spec.Name == logical+suffix && item.Spec.Labels["external_path"] == name {
									matched[suffix] = item.ID
								}
							}
						}
					}
					require.NoError(t, listDockerErr)
					require.NoError(t, syncErr)
					require.Len(t, matched, len(tc.expected))
					services := map[string]string{}
					tasksBefore := map[string]string{}
					for suffix, value := range tc.expected {
						services[suffix], tasksBefore[suffix] = awsCheckService(t, ctx, docker, logical+suffix, matched[suffix], value)
					}
					_, syncErr = synchronizer.Sync(ctx)
					capture(ctx)
					require.NoError(t, syncErr)
					listed, listDockerErr = docker.SecretList(ctx, dock.SecretListOptions{})
					require.NoError(t, listDockerErr)
					for suffix, id := range matched {
						found := false
						for _, item := range listed.Items {
							if item.ID == id && item.Spec.Name == logical+suffix {
								found = true
							}
						}
						require.True(t, found, "unchanged sync replaced secret")
						tasks, taskErr := docker.TaskList(ctx, dock.TaskListOptions{Filters: dock.Filters{}.Add("service", services[suffix])})
						require.NoError(t, taskErr)
						require.Len(t, tasks.Items, 1)
						require.Equal(t, tasksBefore[suffix], tasks.Items[0].ID, "unchanged sync replaced task")
					}
					if tc.name == "selected" {
						awsRotationRecovery(t, ctx, client, docker, provider, synchronizer, name, logical, arn, original, versions, matched, services, capture)
					}
					return
				}
				if time.Now().After(deadline) {
					t.Fatal("secret did not become visible before deadline")
				}
				select {
				case <-ctx.Done():
					t.Fatal("context expired waiting for visibility")
				case <-time.After(2 * time.Second):
				}
			}
		})
	}
	t.Run("grpc-create", func(t *testing.T) { awsGRPCCreate(t, ctx, client, docker, account, cfg.Region, prefix+"grpc/") })
}

func awsOwnedARN(arn, account, region, name string) bool {
	expected := fmt.Sprintf("arn:aws:secretsmanager:%s:%s:secret:%s-", region, account, name)
	return strings.HasPrefix(arn, expected) && len(strings.TrimPrefix(arn, expected)) == 6
}

func cleanupAWSSecret(t *testing.T, client *secretsmanager.Client, arn, account, region, name string) {
	t.Helper()
	if !strings.HasPrefix(name, "cloud-secrets-e2e/") || !awsOwnedARN(arn, account, region, name) {
		t.Errorf("refusing cleanup of unconfirmed resource %s", name)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	described, err := client.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: sdkaws.String(arn)})
	if err != nil {
		t.Errorf("could not inspect test resource before cleanup: %s", name)
		return
	}
	if described.DeletedDate != nil {
		if _, err = client.RestoreSecret(ctx, &secretsmanager.RestoreSecretInput{SecretId: sdkaws.String(arn)}); err != nil {
			t.Errorf("could not restore test resource before cleanup: %s", name)
			return
		}
		for {
			described, err = client.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: sdkaws.String(arn)})
			if err != nil {
				t.Errorf("could not verify restoration before cleanup: %s", name)
				return
			}
			if described.DeletedDate == nil {
				break
			}
			select {
			case <-ctx.Done():
				t.Errorf("restoration not confirmed before cleanup: %s", name)
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
	_, err = client.DeleteSecret(ctx, &secretsmanager.DeleteSecretInput{SecretId: sdkaws.String(arn), ForceDeleteWithoutRecovery: sdkaws.Bool(true)})
	if err != nil {
		t.Errorf("force delete failed for %s", name)
		return
	}
	for {
		_, err = client.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: sdkaws.String(arn)})
		var notFound *types.ResourceNotFoundException
		if errors.As(err, &notFound) {
			return
		}
		if err != nil {
			t.Errorf("could not verify deletion of %s", name)
			return
		}
		select {
		case <-ctx.Done():
			t.Errorf("deletion not confirmed for %s", name)
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func cleanupAWSSwarmSecrets(t *testing.T, client *dock.Client, ids []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, id := range ids {
		if _, err := client.SecretRemove(ctx, id, dock.SecretRemoveOptions{}); err != nil && !errdefs.IsNotFound(err) {
			t.Errorf("failed to remove test Docker secret by ID")
		}
	}
}

func awsCheckService(t *testing.T, ctx context.Context, docker *dock.Client, name, secretID string, value []byte) (string, string) {
	t.Helper()
	digest := sha256.Sum256(value)
	services := dockertester.NewServiceTester(docker)
	id, err := services.Deploy(ctx, swarm.ServiceSpec{Annotations: swarm.Annotations{Name: name + "-check"}, Mode: oneReplica(), TaskTemplate: swarm.TaskSpec{ContainerSpec: &swarm.ContainerSpec{Image: "alpine:3.20", Command: []string{"sh", "-ec", fmt.Sprintf("echo '%x  /run/secrets/value' | sha256sum -c - >/dev/null; exec sleep 600", digest)}, Secrets: []*swarm.SecretReference{dockertester.SecretRef("value", name, secretID)}}}})
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := services.DeleteAndWait(cleanup, id); err != nil {
			t.Error("remove test service failed")
		}
	})
	require.NoError(t, services.WaitHealthy(ctx, id))
	tasks, err := docker.TaskList(ctx, dock.TaskListOptions{Filters: dock.Filters{}.Add("service", id)})
	require.NoError(t, err)
	require.Len(t, tasks.Items, 1)
	return id, tasks.Items[0].ID
}

// recordAWSARN keeps the original exact identifier for independent post-run verification.
func recordAWSARN(arn string) error {
	ledger, err := os.OpenFile(os.Getenv("CS_AWS_E2E_ARN_LEDGER"), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return errors.New("could not open private ARN ledger")
	}
	_, writeErr := ledger.WriteString(arn + "\n")
	closeErr := ledger.Close()
	if writeErr != nil || closeErr != nil {
		return errors.New("could not record test resource identifier")
	}
	return nil
}

// awsCapture records actual Docker IDs immediately after each Sync, including staged versions.
func awsCapture(t *testing.T, client *dock.Client, source, logical string, versions map[string]bool, ids *[]string) func(context.Context) {
	t.Helper()
	allowed := map[string]bool{logical: true, logical + "-username": true, logical + "-password": true, logical + "-extra": true, logical + "-count": true}
	return func(_ context.Context) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		listed, err := client.SecretList(ctx, dock.SecretListOptions{})
		require.NoError(t, err, "capture Docker IDs after Sync")
		seen := map[string]bool{}
		for _, id := range *ids {
			seen[id] = true
		}
		for _, item := range listed.Items {
			labels := item.Spec.Labels
			if !allowed[labels["logical_path"]] {
				continue
			}
			if labels["external_path"] != source || labels["cloud-secrets.secret.managed"] != "true" || !versions[labels["external_version_id"]] {
				t.Fatal("conflicting test Docker secret ownership")
			}
			if !seen[item.ID] {
				*ids = append(*ids, item.ID)
				seen[item.ID] = true
			}
		}
	}
}

// recordAWSName preserves an intent record if a process dies before it receives an ARN.
func recordAWSName(t *testing.T, name string) {
	t.Helper()
	ledger, err := os.OpenFile(os.Getenv("CS_AWS_E2E_ARN_LEDGER")+".names", os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal("could not open private name ledger")
	}
	_, writeErr := ledger.WriteString(name + "\n")
	closeErr := ledger.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatal("could not record test resource name")
	}
}
