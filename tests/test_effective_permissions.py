"""
Effective-permissions prerequisite layer tests. Inline fixtures only --
the real identity-fixtures dataset is next session's task (see
docs/ARCHITECTURE.md, non-negotiable #1's acceptance target).

Test 3 below is the real-world case this whole layer exists to catch: a
correctly-scoped IAM policy statement, verified individually via
`aws iam simulate-custom-policy`, that had zero practical effect because
the identity also belonged to a group carrying AdministratorAccess.
"""

from ciem_engine.effective_permissions import compute_effective_permissions, resolve_grants
from ciem_engine.findings import detect_shadowed_grants
from ciem_engine.models import (
    Cloud,
    Effect,
    Grant,
    Identity,
    PolicyStatement,
)


def test_union_of_direct_and_group_inherited_grants_with_provenance():
    direct = Grant(
        source_name="S3ReadOnly",
        statements=(
            PolicyStatement(
                effect=Effect.ALLOW,
                actions=("s3:GetObject",),
                resources=("arn:aws:s3:::reports-bucket/*",),
            ),
        ),
    )
    group_policies = {
        "billing-viewers": [
            Grant(
                source_name="BillingReadOnly",
                statements=(
                    PolicyStatement(
                        effect=Effect.ALLOW,
                        actions=("billing:ViewBill",),
                        resources=("*",),
                    ),
                ),
            ),
        ],
    }
    identity = Identity(
        identity_id="EMP0100",
        display_name="Test User",
        cloud=Cloud.AWS,
        direct_grants=[direct],
        group_memberships=["billing-viewers"],
    )

    resolved = resolve_grants(identity, group_policies)
    assert len(resolved) == 2
    inherited = [g for g in resolved if g.source_name == "BillingReadOnly"][0]
    assert inherited.via_group == "billing-viewers"
    direct_resolved = [g for g in resolved if g.source_name == "S3ReadOnly"][0]
    assert direct_resolved.via_group is None

    eps = compute_effective_permissions(identity, group_policies)
    actions_by_source = {p.action: p.granted_by for p in eps.permissions}
    assert actions_by_source["s3:GetObject"] == ("S3ReadOnly",)
    assert actions_by_source["billing:ViewBill"] == ("BillingReadOnly",)


def test_explicit_deny_overrides_allow_for_same_action_and_resource():
    allow_grant = Grant(
        source_name="BroadS3Access",
        statements=(
            PolicyStatement(
                effect=Effect.ALLOW,
                actions=("s3:DeleteObject",),
                resources=("arn:aws:s3:::sensitive-bucket/*",),
            ),
        ),
    )
    deny_grant = Grant(
        source_name="DenyDeleteOnSensitiveBucket",
        statements=(
            PolicyStatement(
                effect=Effect.DENY,
                actions=("s3:DeleteObject",),
                resources=("arn:aws:s3:::sensitive-bucket/*",),
            ),
        ),
    )
    identity = Identity(
        identity_id="EMP0101",
        display_name="Test User",
        cloud=Cloud.AWS,
        direct_grants=[allow_grant, deny_grant],
        group_memberships=[],
    )

    eps = compute_effective_permissions(identity, group_policies={})
    denied_pair = [
        p for p in eps.permissions
        if p.action == "s3:DeleteObject" and p.resource == "arn:aws:s3:::sensitive-bucket/*"
    ]
    assert denied_pair == []


def test_narrow_grant_shadowed_by_group_administrator_access():
    narrow_grant = Grant(
        source_name="GRCPlatformPolicy",
        statements=(
            PolicyStatement(
                effect=Effect.ALLOW,
                actions=("iam:PassRole",),
                resources=("arn:aws:iam::123456789012:role/grc-platform-role",),
            ),
        ),
    )
    admin_grant = Grant(
        source_name="AdministratorAccess",
        statements=(
            PolicyStatement(
                effect=Effect.ALLOW,
                actions=("*",),
                resources=("*",),
            ),
        ),
    )
    group_policies = {"infra-administrators": [admin_grant]}
    identity = Identity(
        identity_id="EMP0033",
        display_name="Shadowed Grant Identity",
        cloud=Cloud.AWS,
        direct_grants=[narrow_grant],
        group_memberships=["infra-administrators"],
    )

    eps = compute_effective_permissions(identity, group_policies)
    findings = detect_shadowed_grants(eps)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.identity_id == "EMP0033"
    assert finding.narrow_grant_source == "GRCPlatformPolicy"
    assert finding.broad_grant_source == "AdministratorAccess"
    assert finding.shadowed_actions == ("iam:PassRole",)


def test_no_shadowed_grant_finding_without_an_admin_level_grant():
    narrow_grant = Grant(
        source_name="GRCPlatformPolicy",
        statements=(
            PolicyStatement(
                effect=Effect.ALLOW,
                actions=("iam:PassRole",),
                resources=("arn:aws:iam::123456789012:role/grc-platform-role",),
            ),
        ),
    )
    other_grant = Grant(
        source_name="S3ReadOnly",
        statements=(
            PolicyStatement(
                effect=Effect.ALLOW,
                actions=("s3:GetObject",),
                resources=("arn:aws:s3:::reports-bucket/*",),
            ),
        ),
    )
    identity = Identity(
        identity_id="EMP0102",
        display_name="No Admin Grant Identity",
        cloud=Cloud.AWS,
        direct_grants=[narrow_grant, other_grant],
        group_memberships=[],
    )

    eps = compute_effective_permissions(identity, group_policies={})
    assert detect_shadowed_grants(eps) == []
