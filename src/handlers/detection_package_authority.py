"""Enforce exact package content scope on temporary Core bootstrap review grants."""

from contextlib import contextmanager

from ..management.approval_authority import FencedReviews, OwnerAuthority

PACKAGE_CONTENT_PIN = "package_content_sha256"


class _PackageAuthority(OwnerAuthority):
    package_content = None

    @contextmanager
    def for_plan(self, plan, material):
        previous = self.package_content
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
            self.package_content = previous

    def __call__(self, principal):
        grant = super().__call__(principal)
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
