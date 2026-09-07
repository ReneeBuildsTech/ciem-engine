# Canvas auto-shutdown-on-idle

Cost guardrail for the CIEM/agentic-AI-IAM thread: automatically stops an
idle SageMaker Canvas app after 30 minutes, so a forgotten Canvas session
doesn't quietly run up charges overnight.

## Status: deployed and live

Deployed 2026-09-06 against `ciem-engine-domain` (`<sagemaker-domain-id>`, `us-east-1`),
user profile `<user-profile-name>`. Stack `canvas-auto-shutdown-<user-profile-name>`: `CREATE_COMPLETE`.
Lambda `canvas-auto-shutdown-<user-profile-name>-DeleteCanvasAppFunction`: `Active`.
CloudWatch alarm `canvas-auto-shutdown-<user-profile-name>-TimeSinceLastActiveAlarm`:
`OK`, threshold 1800s (30 min), 300s (5 min) evaluation period, scoped to
this exact domain + user profile. EventBridge rule wired to the alarm's
exact ARN, targeting the Lambda. Deployed immediately after the Canvas
app reached `InService` -- no window where the domain existed without
this guardrail.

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
