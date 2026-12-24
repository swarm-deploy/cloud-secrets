package e2e

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/google/uuid"
	"github.com/moby/moby/api/types/swarm"
	dock "github.com/moby/moby/client"
	"github.com/stretchr/testify/require"
	"github.com/swarm-deploy/cloud-secrets/internal/api"
	"github.com/swarm-deploy/cloud-secrets/internal/application/cs"
	projectconfig "github.com/swarm-deploy/cloud-secrets/internal/config"
	"github.com/swarm-deploy/cloud-secrets/internal/metrics"
	provideraws "github.com/swarm-deploy/cloud-secrets/internal/providers/aws"
	"github.com/swarm-deploy/cloud-secrets/internal/secretname"
	grpcapi "github.com/swarm-deploy/cloud-secrets/pkg/grpc-api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func awsGRPCCreate(t *testing.T, ctx context.Context, client *secretsmanager.Client, docker *dock.Client, account, region, scope string) {
	t.Helper()
	logical := "aws-e2e-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	name := scope + logical
	cfg := projectconfig.Config{AWS: &provideraws.Config{Region: region, SecretPrefix: scope, SecretOmitPrefix: true, FolderDelimiter: secretname.FolderDelimiterDash}}
	cfg.CloudSecrets.Provider = projectconfig.ProviderNameAWS
	cfg.CloudSecrets.SecretNameFolderDelimiter = secretname.FolderDelimiterDash
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_grpc_e2e"})
	app, err := cs.NewApplication(ctx, cfg, group)
	require.NoError(t, err)
	server := grpc.NewServer()
	svc := api.NewService("e2e", app.Provider(), app)
	grpcapi.RegisterSecretsServer(server, svc)
	grpcapi.RegisterControllerServer(server, svc)
	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); _ = listener.Close() })
	conn, err := grpc.NewClient("passthrough:///aws-e2e", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	secrets := grpcapi.NewSecretsClient(conn)
	controller := grpcapi.NewControllerClient(conn)
	value := []byte("synthetic-grpc-value")
	var arn string
	created := false
	recorded := false
	snapshots := []swarm.Secret{}
	resolve := func(resolveCtx context.Context) error {
		if arn != "" {
			return nil
		}
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			described, describeErr := client.DescribeSecret(resolveCtx, &secretsmanager.DescribeSecretInput{SecretId: sdkaws.String(name)})
			if describeErr == nil {
				candidate := sdkaws.ToString(described.ARN)
				if sdkaws.ToString(described.Name) != name || !awsOwnedARN(candidate, account, region, name) {
					return errors.New("unconfirmed test resource ownership")
				}
				arn = candidate
				return nil
			}
			select {
			case <-resolveCtx.Done():
				return resolveCtx.Err()
			case <-time.After(time.Second):
			}
		}
		return errors.New("test resource ARN could not be resolved")
	}
	captureSnapshot := func() {
		captureCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		listed, listErr := docker.SecretList(captureCtx, dock.SecretListOptions{})
		require.NoError(t, listErr, "capture Docker IDs after gRPC Sync")
		for _, item := range listed.Items {
			if item.Spec.Labels["logical_path"] == logical {
				snapshots = append(snapshots, item)
			}
		}
	}
	t.Cleanup(func() {
		if !created {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := resolve(cleanupCtx); err != nil {
			t.Errorf("could not resolve created test resource %s for cleanup", name)
			return
		}
		if !recorded {
			recordAWSARN(t, arn)
			recorded = true
		}
		ids := []string{}
		seen := map[string]bool{}
		for _, item := range snapshots {
			labels := item.Spec.Labels
			if labels["external_path"] != name || labels["cloud-secrets.secret.managed"] != "true" || labels["aws.secretsmanager.account"] != account || labels["aws.secretsmanager.region"] != region || labels["aws.secretsmanager.partition"] != "aws" || labels["aws.secretsmanager.scope"] != scope || labels["aws.secretsmanager.suffix"] != arn[len(arn)-6:] {
				t.Error("conflicting test Docker secret ownership")
				continue
			}
			if !seen[item.ID] {
				ids = append(ids, item.ID)
				seen[item.ID] = true
			}
		}
		cleanupAWSSwarmSecrets(t, docker, ids)
		cleanupAWSSecret(t, client, arn, account, region, name)
	})
	recordAWSName(t, name)
	response, err := secrets.Create(ctx, &grpcapi.CreateSecretRequest{Path: logical, Value: value, Description: "e2e"})
	if err != nil {
		t.Fatal("gRPC Create failed")
	}
	created = true
	_, firstErr := controller.Sync(ctx, &grpcapi.SyncRequest{})
	t.Logf("first gRPC Sync status: %s", status.Code(firstErr))
	captureSnapshot()
	if firstErr == nil {
		found := false
		for _, item := range snapshots {
			if item.Spec.Name == logical && item.Spec.Labels["external_path"] == name {
				found = true
			}
		}
		require.True(t, found, "first successful Sync did not create Docker secret")
	}
	resolveCtx, resolveCancel := context.WithTimeout(context.Background(), 70*time.Second)
	resolveErr := resolve(resolveCtx)
	resolveCancel()
	if resolveErr != nil {
		t.Fatal("created resource ARN could not be resolved")
	}
	recordAWSARN(t, arn)
	recorded = true
	require.Equal(t, logical, response.GetPath())
	deadline := time.Now().Add(6 * time.Minute)
	var secretID string
	for {
		for _, item := range snapshots {
			if item.Spec.Name == logical && item.Spec.Labels["external_path"] == name && item.Spec.Labels["aws.secretsmanager.suffix"] == arn[len(arn)-6:] {
				secretID = item.ID
			}
		}
		if secretID != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("gRPC Sync did not converge")
		}
		select {
		case <-ctx.Done():
			t.Fatal("gRPC Sync timed out")
		case <-time.After(2 * time.Second):
		}
		_, _ = controller.Sync(ctx, &grpcapi.SyncRequest{})
		captureSnapshot()
	}
	_, _ = awsCheckService(t, ctx, docker, logical, secretID, value)
	_, err = secrets.Create(ctx, &grpcapi.CreateSecretRequest{Path: logical, Value: []byte("synthetic-overwrite")})
	require.Equal(t, codes.AlreadyExists, status.Code(err), "duplicate Create must not overwrite")
	current, err := client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: sdkaws.String(arn), VersionStage: sdkaws.String("AWSCURRENT")})
	if err != nil {
		t.Fatal("could not verify duplicate Create")
	}
	if sdkaws.ToString(current.SecretString) != string(value) {
		t.Fatal("duplicate Create changed value")
	}
}
