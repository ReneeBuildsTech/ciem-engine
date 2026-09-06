#!/bin/bash
# deploy.sh -- deploys the SageMaker Canvas auto-shutdown-on-idle stack,
# scoped to a single domain + user profile.
#
# Source: aws-samples/sagemaker-canvas-auto-shutdown-on-idle
#         (templates/canvas-autoshutdown-one-domain-one-user.yaml,
#         vendored unmodified alongside this script)
#
# Usage:
#   ./deploy.sh <DomainId> <UserProfileName>
#
# Example:
#   ./deploy.sh d-abc123def456 <user-profile-name>
#
# IdleTimeout (1800s = 30 min) and AlarmPeriod (300s = 5 min) are
# pre-filled per the CIEM/agentic-AI-IAM thread cost-guardrails decision
# -- see README.md in this directory for why those values.

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "Usage: $0 <DomainId> <UserProfileName>" >&2
    echo "  DomainId must match pattern d-[a-zA-Z0-9]{12}" >&2
    exit 1
fi

DOMAIN_ID="$1"
USER_PROFILE_NAME="$2"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK_NAME="canvas-auto-shutdown-${USER_PROFILE_NAME}"

if ! [[ "$DOMAIN_ID" =~ ^d-[a-zA-Z0-9]{12}$ ]]; then
    echo "FATAL: DomainId '$DOMAIN_ID' doesn't match required pattern d-[a-zA-Z0-9]{12}" >&2
    exit 1
fi

echo "Deploying stack '${STACK_NAME}' -- domain=${DOMAIN_ID}, user=${USER_PROFILE_NAME}, idle timeout=1800s (30 min)"

aws cloudformation deploy \
    --template-file "${SCRIPT_DIR}/canvas-autoshutdown-one-domain-one-user.yaml" \
    --stack-name "${STACK_NAME}" \
    --parameter-overrides \
        DomainId="${DOMAIN_ID}" \
        UserProfileName="${USER_PROFILE_NAME}" \
        IdleTimeout=1800 \
        AlarmPeriod=300 \
    --capabilities CAPABILITY_IAM

echo
echo "Deployed. Verify with:"
echo "  aws cloudformation describe-stacks --stack-name ${STACK_NAME} --query 'Stacks[0].StackStatus'"
echo "  aws lambda get-function --function-name ${STACK_NAME}-DeleteCanvasAppFunction"
echo "  aws cloudwatch describe-alarms --alarm-names ${STACK_NAME}-TimeSinceLastActiveAlarm"
