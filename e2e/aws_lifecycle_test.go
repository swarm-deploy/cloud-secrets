package e2e

import (
	"context"
	"testing"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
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

func awsRotationRecovery(t *testing.T, ctx context.Context, client *secretsmanager.Client, docker *dock.Client, provider *provideraws.Provider, synchronizer *syncer.Synchronizer, scope, name, logical, arn, original string, initialIDs, checks map[string]string) {
	t.Helper()
	services := dockertester.NewServiceTester(docker)
	for _, id := range checks {
		require.NoError(t, services.DeleteAndWait(ctx, id))
	}
	usedService, oldTask := awsRunningService(t, ctx, docker, logical+"-used", logical+"-username", initialIDs["-username"])
	unrelated, otherTask := awsRunningService(t, ctx, docker, logical+"-unrelated", "", "")
	newJSON := `{"username":"synthetic-user-new","password":"synthetic-pass-new","extra":"synthetic-extra-new"}`
	token := uuid.NewString()
	put, err := client.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{SecretId: sdkaws.String(arn), ClientRequestToken: &token, SecretString: &newJSON, VersionStages: []string{"AWSPENDING"}})
	if err != nil {
		t.Fatal("could not create pending test version")
	}
	pending := sdkaws.ToString(put.VersionId)
	require.NotEmpty(t, pending)
	_, err = synchronizer.Sync(ctx)
	require.NoError(t, err)
	current := awsFindSecret(t, ctx, docker, logical+"-username", name)
	require.Equal(t, initialIDs["-username"], current.ID, "pending rotated secret")
	require.Equal(t, oldTask, awsRunningTask(t, ctx, docker, usedService), "pending restarted service")
	_, err = client.UpdateSecretVersionStage(ctx, &secretsmanager.UpdateSecretVersionStageInput{SecretId: sdkaws.String(arn), VersionStage: sdkaws.String("AWSCURRENT"), MoveToVersionId: &pending, RemoveFromVersionId: &original})
	if err != nil {
		t.Fatal("could not promote pending test version")
	}
	rotated := awsWaitVersion(t, ctx, docker, provider, synchronizer, logical+"-username", name, pending)
	require.NotEqual(t, initialIDs["-username"], rotated.ID)
	awsWaitDifferentTask(t, ctx, docker, usedService, oldTask)
	require.Equal(t, otherTask, awsRunningTask(t, ctx, docker, unrelated), "unrelated service restarted")
	checkID, _ := awsCheckService(t, ctx, docker, logical+"-username", rotated.ID, []byte("synthetic-user-new"))
	require.NoError(t, services.DeleteAndWait(ctx, checkID))
	rotatedTask := awsRunningTask(t, ctx, docker, usedService)
	_, err = client.UpdateSecretVersionStage(ctx, &secretsmanager.UpdateSecretVersionStageInput{SecretId: sdkaws.String(arn), VersionStage: sdkaws.String("AWSCURRENT"), MoveToVersionId: &original, RemoveFromVersionId: &pending})
	if err != nil {
		t.Fatal("could not roll back test version")
	}
	restored := awsWaitVersion(t, ctx, docker, provider, synchronizer, logical+"-username", name, original)
	awsWaitDifferentTask(t, ctx, docker, usedService, rotatedTask)
	checkID, _ = awsCheckService(t, ctx, docker, logical+"-username", restored.ID, []byte("synthetic-user"))
	require.NoError(t, services.DeleteAndWait(ctx, checkID))
	require.Equal(t, otherTask, awsRunningTask(t, ctx, docker, unrelated), "unrelated service restarted on rollback")
	// Test a recoverable deletion with the cleanup policy enabled.
	group := metrics.NewGroup(metrics.CreateGroupParams{Namespace: "aws_cleanup_e2e"})
	cleanupSync := syncer.NewSynchronizer(engine.NewDockerClient(docker, group.Docker), provider, group.Secrets, true, secretname.FolderDelimiterDash)
	_, err = client.DeleteSecret(ctx, &secretsmanager.DeleteSecretInput{SecretId: sdkaws.String(arn), RecoveryWindowInDays: sdkaws.Int64(7)})
	if err != nil {
		t.Fatal("could not schedule test source deletion")
	}
	awsWaitDeletedDate(t, ctx, client, arn, true)
	_, _ = cleanupSync.Sync(ctx)
	kept := awsFindSecret(t, ctx, docker, logical+"-username", name)
	require.Equal(t, restored.ID, kept.ID, "recoverable source lost its Docker secret")
	_, err = client.RestoreSecret(ctx, &secretsmanager.RestoreSecretInput{SecretId: sdkaws.String(arn)})
	if err != nil {
		t.Fatal("could not restore test source")
	}
	awsWaitDeletedDate(t, ctx, client, arn, false)
	_ = awsWaitVersion(t, ctx, docker, provider, synchronizer, logical+"-username", name, original)
	// Add extra without a version change; exclude the used username and later an unused extra.
	awsSetTag(t, ctx, client, arn, "username password extra")
	awsWaitField(t, ctx, provider, logical+"-extra", true)
	_, err = cleanupSync.Sync(ctx)
	require.NoError(t, err)
	extra := awsFindSecret(t, ctx, docker, logical+"-extra", name)
	user := awsFindSecret(t, ctx, docker, logical+"-username", name)
	require.Equal(t, restored.ID, user.ID, "tag change rotated existing field")
	require.Equal(t, original, extra.Spec.Labels["external_version_id"])
	awsSetTag(t, ctx, client, arn, "password extra")
	awsWaitField(t, ctx, provider, logical+"-username", false)
	_, err = cleanupSync.Sync(ctx)
	require.NoError(t, err)
	require.Equal(t, user.ID, awsFindSecret(t, ctx, docker, logical+"-username", name).ID, "used excluded field removed")
	awsSetTag(t, ctx, client, arn, "password")
	awsWaitField(t, ctx, provider, logical+"-extra", false)
	_, err = cleanupSync.Sync(ctx)
	require.NoError(t, err)
	deadline := time.Now().Add(8 * time.Minute)
	for {
		select {
		case <-ctx.Done():
			t.Fatal("cleanup timed out")
		case <-time.After(15 * time.Second):
		}
		_, syncErr := cleanupSync.Sync(ctx)
		if syncErr == nil && !awsHasSecret(ctx, docker, extra.ID) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unused excluded field was not safely cleaned")
		}
	}
	require.Equal(t, user.ID, awsFindSecret(t, ctx, docker, logical+"-username", name).ID, "used field removed during cleanup")
	_ = scope
}

func awsSetTag(t *testing.T, ctx context.Context, client *secretsmanager.Client, arn, value string) {
	t.Helper()
	_, err := client.TagResource(ctx, &secretsmanager.TagResourceInput{SecretId: sdkaws.String(arn), Tags: []types.Tag{{Key: sdkaws.String("cloud-secrets.extract"), Value: sdkaws.String(value)}}})
	if err != nil {
		t.Fatal("failed to change synthetic extraction tag")
	}
}

func awsWaitField(t *testing.T, ctx context.Context, provider *provideraws.Provider, name string, present bool) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Minute)
	for {
		list, err := provider.ListSecrets(ctx)
		_, ok := list[name]
		if err == nil && ok == present {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("tag update did not become visible")
		}
		select {
		case <-ctx.Done():
			t.Fatal("tag update timed out")
		case <-time.After(2 * time.Second):
		}
	}
}

func awsWaitDeletedDate(t *testing.T, ctx context.Context, client *secretsmanager.Client, arn string, deleted bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		out, err := client.DescribeSecret(ctx, &secretsmanager.DescribeSecretInput{SecretId: sdkaws.String(arn)})
		if err == nil && (out.DeletedDate != nil) == deleted {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("source deletion state did not converge")
		}
		select {
		case <-ctx.Done():
			t.Fatal("source state timed out")
		case <-time.After(2 * time.Second):
		}
	}
}

func awsFindSecret(t *testing.T, ctx context.Context, docker *dock.Client, logical, name string) swarm.Secret {
	t.Helper()
	listed, err := docker.SecretList(ctx, dock.SecretListOptions{})
	require.NoError(t, err)
	for _, s := range listed.Items {
		if s.Spec.Name == logical && s.Spec.Labels["external_path"] == name {
			return s
		}
	}
	t.Fatalf("test Docker secret %s not found", logical)
	return swarm.Secret{}
}
func awsHasSecret(ctx context.Context, docker *dock.Client, id string) bool {
	listed, err := docker.SecretList(ctx, dock.SecretListOptions{})
	if err != nil {
		return true
	}
	for _, s := range listed.Items {
		if s.ID == id {
			return true
		}
	}
	return false
}
func awsWaitVersion(t *testing.T, ctx context.Context, docker *dock.Client, provider *provideraws.Provider, synchronizer *syncer.Synchronizer, logical, name, version string) swarm.Secret {
	t.Helper()
	deadline := time.Now().Add(6 * time.Minute)
	for {
		listed, err := provider.ListSecrets(ctx)
		if err == nil && listed[logical].VersionID == version {
			_, err = synchronizer.Sync(ctx)
			if err == nil {
				secrets, listErr := docker.SecretList(ctx, dock.SecretListOptions{})
				if listErr == nil {
					for _, s := range secrets.Items {
						if s.Spec.Name == logical && s.Spec.Labels["external_path"] == name && s.Spec.Labels["external_version_id"] == version {
							// A second pass moves services from the temporary version back to the stable parent.
							if _, finishErr := synchronizer.Sync(ctx); finishErr == nil {
								return s
							}
						}
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("version did not converge")
		}
		select {
		case <-ctx.Done():
			t.Fatal("version convergence timed out")
		case <-time.After(2 * time.Second):
		}
	}
}
func awsRunningService(t *testing.T, ctx context.Context, docker *dock.Client, name, secretName, secretID string) (string, string) {
	t.Helper()
	spec := swarm.ServiceSpec{Annotations: swarm.Annotations{Name: name}, Mode: oneReplica(), TaskTemplate: swarm.TaskSpec{ContainerSpec: &swarm.ContainerSpec{Image: "alpine:3.20", Command: []string{"sleep", "1800"}}}}
	if secretID != "" {
		spec.TaskTemplate.ContainerSpec.Secrets = []*swarm.SecretReference{dockertester.SecretRef("value", secretName, secretID)}
	}
	services := dockertester.NewServiceTester(docker)
	id, err := services.Deploy(ctx, spec)
	require.NoError(t, err)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := services.DeleteAndWait(cleanup, id); err != nil {
			t.Error("remove test service failed")
		}
	})
	require.NoError(t, services.WaitHealthy(ctx, id))
	return id, awsRunningTask(t, ctx, docker, id)
}
func awsRunningTask(t *testing.T, ctx context.Context, docker *dock.Client, id string) string {
	t.Helper()
	tasks, err := docker.TaskList(ctx, dock.TaskListOptions{Filters: dock.Filters{}.Add("service", id)})
	require.NoError(t, err)
	for _, task := range tasks.Items {
		if task.Status.State == swarm.TaskStateRunning {
			return task.ID
		}
	}
	t.Fatal("test service has no running task")
	return ""
}
func awsWaitDifferentTask(t *testing.T, ctx context.Context, docker *dock.Client, id, previous string) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for {
		tasks, err := docker.TaskList(ctx, dock.TaskListOptions{Filters: dock.Filters{}.Add("service", id)})
		if err == nil {
			for _, task := range tasks.Items {
				if task.Status.State == swarm.TaskStateRunning && task.ID != previous {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("rotated service task did not restart")
		}
		select {
		case <-ctx.Done():
			t.Fatal("service restart timed out")
		case <-time.After(time.Second):
		}
	}
}
