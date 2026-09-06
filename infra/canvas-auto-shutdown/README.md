# Canvas auto-shutdown-on-idle

Cost guardrail for the CIEM/agentic-AI-IAM thread: automatically stops an
idle SageMaker Canvas app after 30 minutes, so a forgotten Canvas session
doesn't quietly run up charges overnight.

## What this deploys

The official [`aws-samples/sagemaker-canvas-auto-shutdown-on-idle`](https://github.com/aws-samples/sagemaker-canvas-auto-shutdown-on-idle)
solution, `one-domain-one-user` variant -- scoped to a single SageMaker
domain and a single user profile, not all domains/all users. A Lambda
function stops the Canvas app when a CloudWatch alarm on the
`/aws/sagemaker/Canvas/AppActivity` `TimeSinceLastActive` metric fires.

`canvas-autoshutdown-one-domain-one-user.yaml` is vendored here unmodified
from the upstream repo.

## Why it's not deployed yet

**No SageMaker Domain exists in this account yet** (checked
`us-east-1`/`us-west-2`/`us-east-2`/`eu-west-1` -- all empty). The
template's `DomainId` and `UserProfileName` parameters are required, with
no defaults -- there's nothing to scope this to until a domain and a
Canvas-enabled user profile are created. That's a separate provisioning
decision (EFS, VPC/subnet, execution role) outside this guardrail's scope.

## Deploy once a domain + user profile exist

```bash
./deploy.sh <DomainId> <UserProfileName>
```

`IdleTimeout` (1800s / 30 min) and `AlarmPeriod` (300s / 5 min) are
pre-filled in `deploy.sh` -- the 5-minute evaluation window is scaled from
the template's own default ratio (20-min period : 2-hour timeout) so the
alarm checks frequently enough relative to the much shorter 30-minute
threshold, rather than lagging behind it.

Verify deployment for real, not just a clean `deploy` exit code:

```bash
aws cloudformation describe-stacks --stack-name canvas-auto-shutdown-<UserProfileName> --query 'Stacks[0].StackStatus'
aws lambda get-function --function-name canvas-auto-shutdown-<UserProfileName>-DeleteCanvasAppFunction
aws cloudwatch describe-alarms --alarm-names canvas-auto-shutdown-<UserProfileName>-TimeSinceLastActiveAlarm
```
