"""ApprovalResult normalization tests — action-precedence, id aliasing, expiry."""

from openbox_core.contracts.results import ApprovalResult, Verdict


class TestDecisionPrecedence:
    def test_conflicting_actions_block(self):
        result = ApprovalResult.from_dict({"verdict": "block", "action": "continue"})
        assert result.verdict is Verdict.BLOCK
        assert result.action == "block"

    def test_verdict_without_action_blocks(self):
        result = ApprovalResult.from_dict({"verdict": "halt"})
        assert result.verdict is Verdict.BLOCK

    def test_absent_both_is_pending_never_auto_allow(self):
        result = ApprovalResult.from_dict({})
        assert result.verdict is None
        assert result.is_pending()
        assert not result.is_blocking()
        assert not result.allow_shaped


class TestIdNormalization:
    def test_id_normalized_to_approval_id(self):
        assert ApprovalResult.from_dict({"id": "legacy-9"}).approval_id == "legacy-9"

    def test_approval_id_preferred_over_id(self):
        result = ApprovalResult.from_dict({"approval_id": "new-1", "id": "legacy-9"})
        assert result.approval_id == "new-1"


class TestExpiry:
    def test_approval_requires_a_live_grant(self):
        for expiry in (None, "garbage", "2001-01-01T00:00:00Z"):
            assert ApprovalResult.from_dict(
                {"action": "allow", "approval_expiration_time": expiry}
            ).is_blocking()
        assert ApprovalResult.from_dict({"action": "allow"}).is_blocking()

    def test_expired_blocks_by_default(self):
        result = ApprovalResult.from_dict({"expired": True})
        assert result.expired is True
        assert result.is_blocking()
        assert not result.is_pending()

    def test_expired_with_explicit_allow_blocks(self):
        result = ApprovalResult.from_dict({"expired": True, "action": "allow"})
        assert result.is_blocking()

    def test_expired_with_block_verdict_blocks(self):
        result = ApprovalResult.from_dict({"expired": True, "verdict": "block"})
        assert result.is_blocking()


class TestPendingAndRaw:
    def test_require_approval_and_constrain_stay_pending(self):
        assert ApprovalResult.from_dict({"action": "require_approval"}).is_pending()
        assert ApprovalResult.from_dict({"action": "constrain"}).is_pending()

    def test_block_is_blocking_not_pending(self):
        result = ApprovalResult.from_dict({"action": "block", "reason": "nope"})
        assert result.is_blocking()
        assert not result.is_pending()
        assert result.reason == "nope"

    def test_raw_preserved(self):
        data = {"action": "allow", "surprise": [1, 2]}
        assert ApprovalResult.from_dict(data).raw == data


class TestStrictDecisionVocabulary:
    """C1 hardening: approvals never fail-open on unparseable decisions."""

    def test_empty_action_does_not_shadow_verdict(self):
        result = ApprovalResult.from_dict({"verdict": "require_approval", "action": ""})
        assert result.verdict is Verdict.BLOCK
        assert result.is_blocking()
        assert not result.allow_shaped

    def test_whitespace_action_treated_absent(self):
        result = ApprovalResult.from_dict({"verdict": "block", "action": "   "})
        assert result.verdict is Verdict.BLOCK
        assert result.is_blocking()

    def test_unknown_action_vocabulary_is_pending_never_allow(self):
        for junk in ("denied", "pending", "approved-maybe", "yes"):
            result = ApprovalResult.from_dict({"action": junk})
            assert result.verdict is None, junk
            assert result.is_pending(), junk
            assert not result.allow_shaped, junk

    def test_unknown_verdict_vocabulary_blocks(self):
        result = ApprovalResult.from_dict({"verdict": "banana"})
        assert result.is_blocking()

    def test_empty_both_fields_pending(self):
        result = ApprovalResult.from_dict({"verdict": "", "action": ""})
        assert result.verdict is None
        assert result.is_pending()

    def test_only_current_actions_authorize(self):
        assert not ApprovalResult.from_dict({"action": "continue"}).allow_shaped
        assert (
            ApprovalResult.from_dict({"action": "require_approval"}).verdict
            is Verdict.REQUIRE_APPROVAL
        )
        assert ApprovalResult.from_dict({"action": "halt"}).verdict is Verdict.HALT

    def test_non_string_decision_values_block(self):
        result = ApprovalResult.from_dict({"action": 1, "verdict": True})
        assert result.is_blocking()
