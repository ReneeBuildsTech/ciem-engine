# Canvas auto-shutdown-on-idle

Cost guardrail for the CIEM/agentic-AI-IAM thread: automatically stops an
idle SageMaker Canvas app after 30 minutes, so a forgotten Canvas session
doesn't quietly run up charges overnight.

## Status: superseded 2026-12-02 -- stack and profile removed

On 2026-12-02 the `canvas-auto-shutdown-<user-profile-name>` stack, the
Canvas-managed space and the user profile were deleted, to cut cost. The
domain `ciem-engine-domain` (`<sagemaker-domain-id>`, `us-east-1`) was kept: it
is empty (the home EFS held 6 KB) and no app was running. This directory stays
in the repo as reusable infrastructure code, not as a description of anything
currently deployed.

Why: over the previous 30 days the space's 100 GB gp3 volume was the entire
Canvas cost line. The guardrail below deletes the idle Canvas app, but it does
not cover the space's provisioned storage, so the volume kept billing while
nothing ran (see Known limitation).

Earlier state (superseded): deployed 2026-09-06 against `ciem-engine-domain`,
user profile `<user-profile-name>`, stack `CREATE_COMPLETE`, Lambda `Active`,
alarm `OK` with threshold 1800s (30 min) and a 300s (5 min) evaluation period,
scoped to that domain and user profile, with an EventBridge rule wired to the
alarm's exact ARN and targeting the Lambda. It was deployed immediately after
the Canvas app reached `InService`, so there was no window where the domain
existed without the guardrail. Older `BUILD_LOG.md` entries that say "Domain
`InService`" or "auto-shutdown Lambda `Active`" describe this earlier state.

### Known limitation: provisioned storage is not covered

The guardrail stops idle app-hours: it deletes the Canvas app after 30 idle
minutes. It does not cover the space's provisioned storage (a 100 GB gp3 volume
in the deployment above), which bills for as long as the space exists, whether
or not an app is running.

### To re-add Canvas

`deploy.sh` needs an existing SageMaker domain ID and an existing user profile
name. Creating the domain is not in this repo. With a domain in place:

1. Create a user profile in the domain.
2. Run `./deploy.sh <DomainId> <UserProfileName>`.

## What this deploys

The official [`aws-samples/sagemaker-canvas-auto-shutdown-on-idle`](https://github.com/aws-samples/sagemaker-canvas-auto-shutdown-on-idle)
solution, `one-domain-one-user` variant -- scoped to a single SageMaker
domain and a single user profile, not all domains/all users. A Lambda
function stops the Canvas app when a CloudWatch alarm on the
`/aws/sagemaker/Canvas/AppActivity` `TimeSinceLastActive` metric fires.

## One deviation from upstream: `ReservedConcurrentExecutions` removed

`canvas-autoshutdown-one-domain-one-user.yaml` is vendored here **with one
modification** -- no longer unmodified, and worth flagging clearly rather
than quietly patching around it. The upstream template sets
`ReservedConcurrentExecutions: 1` on the Lambda. This account's total
Lambda concurrency limit is **10** (`aws lambda get-account-settings`),
not AWS's typical default of 1000 -- reserving even 1 execution would
drop `UnreservedConcurrentExecutions` to 9, below AWS's hard-enforced
minimum of 10 unreserved executions account-wide. First deploy attempt
failed on exactly this (`CREATE_FAILED`,
`HandlerErrorCode: InvalidRequest`). Removed the line -- every other
Lambda in this account already runs unreserved, so this brings the
function in line with the rest of the portfolio rather than introducing
a new pattern.

## Deploy elsewhere / redeploy

```bash
./deploy.sh <DomainId> <UserProfileName>
```

`IdleTimeout` (1800s / 30 min) and `AlarmPeriod` (300s / 5 min) are
pre-filled in `deploy.sh`.

Verify deployment for real, not just a clean `deploy` exit code:

```bash
aws cloudformation describe-stacks --stack-name canvas-auto-shutdown-<UserProfileName> --query 'Stacks[0].StackStatus'
aws lambda get-function --function-name canvas-auto-shutdown-<UserProfileName>-DeleteCanvasAppFunction
aws cloudwatch describe-alarms --alarm-names canvas-auto-shutdown-<UserProfileName>-TimeSinceLastActiveAlarm
aws events describe-rule --name canvas-auto-shutdown-<UserProfileName>-CanvasAutoShutdownRule
```

If deploying against a **different** account with a higher Lambda
concurrency limit, `ReservedConcurrentExecutions: 1` from the upstream
template is safe to restore -- the removal here is specific to this
account's low limit, not a general correction to upstream's template.
