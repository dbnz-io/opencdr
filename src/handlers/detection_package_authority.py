"""Enforce exact package content scope on temporary Core bootstrap review grants."""

from contextlib import contextmanager

from ..management.approval_authority import FencedReviews, OwnerAuthority

NOTIFICATION_PIN = "notification_content_sha256"
PACKAGE_CONTENT_PIN = "package_content_sha256"


class _PackageAuthority(OwnerAuthority):
    package_content = None
    notification_content = None
    rule_change = None

    @contextmanager
    def for_plan(self, plan, material):
        previous = self.package_content, self.notification_content, self.rule_change
        self.rule_change = None
        if plan.get("operation") == "package.apply" and plan.get("response_required") is False:
            self.rule_change = (plan["content_sha256"], plan["dependencies_sha256"])
        self.notification_content = (
            plan["content_sha256"]
            if plan.get("operation") == "configuration.write"
            and plan.get("response_required") is False
            else None
        )
        self.package_content = None
        if (
            plan.get("operation") == "package.apply"
            and plan.get("response_required") is False
            and isinstance(material, dict)
            and material["dependencies"]["rules"] == []
        ):
            self.package_content = plan["content_sha256"]
        try:
            yield
        finally:
            self.package_content, self.notification_content, self.rule_change = previous

    def __call__(self, principal):
        grant = super().__call__(principal)
        if (
            grant
            and self.notification_content
            and grant.get(NOTIFICATION_PIN) == self.notification_content
        ):
            from ..domain.management_auth import access_mode
            from ..management.delegation import CURRENT

            if (
                not grant["enabled"]
                or access_mode() != "administrator"
                or CURRENT.get() is not None
            ):
                return {**grant, "permissions": []}
            selected = {
                **grant,
                "expires_at": grant["notification_expires_at"],
                "operations": ["configuration.write"],
                "permissions": ["approve", "mutate", "read"],
            }
            self.observed[principal] = selected
            return selected
        if (
            grant
            and PACKAGE_CONTENT_PIN in grant
            and self.rule_change
            and self.rule_change
            == (
                grant.get("rule_change_content_sha256"),
                grant.get("rule_change_dependencies_sha256"),
            )
        ):
            from ..domain.management_auth import access_mode
            from ..management.delegation import CURRENT

            if (
                not grant["enabled"]
                or access_mode() != "administrator"
                or CURRENT.get() is not None
            ):
                return {**grant, "permissions": []}
            selected = {**grant, "expires_at": grant["rule_change_expires_at"]}
            self.observed[principal] = selected
            return selected
        if grant is not None and PACKAGE_CONTENT_PIN in grant:
            if self.package_content is None or grant[PACKAGE_CONTENT_PIN] != self.package_content:
                return {**grant, "permissions": []}
        return grant


class PackageReviews(FencedReviews):
    def __init__(self, client, table, owner, principal):
        super().__init__(client, table, owner, principal, _PackageAuthority(client, table, owner))

    def propose(self, value, **kwargs):
        with self.authority.for_plan(value, kwargs.get("material")):
            return super().propose(value, **kwargs)

    def decide(self, approval_id, **kwargs):
        _, fixed = self.review(approval_id)
        with self.authority.for_plan(fixed["plan"], fixed.get("material")):
            return super().decide(approval_id, **kwargs)

    def withdraw(self, approval_id, **kwargs):
        _, fixed = self.review(approval_id)
        with self.authority.for_plan(fixed["plan"], fixed.get("material")):
            return super().withdraw(approval_id, **kwargs)

    def authorize(self, approval_id, expected_plan):
        material = None
        if expected_plan.get("operation") == "package.apply":
            _, fixed = self.review(approval_id)
            material = fixed.get("material")
        with self.authority.for_plan(expected_plan, material):
            return super().authorize(approval_id, expected_plan)

    def visible(self, fixed):
        with self.authority.for_plan(fixed["plan"], fixed.get("material")):
            return super().visible(fixed)
