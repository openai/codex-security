"""Check direct session receipts across workbench retries."""

import pytest
from test_workbench_scan_usage import _token_event, _tokens
from test_workbench_scan_usage import deep as deep


@pytest.mark.parametrize("keep_first", [True, False])
@pytest.mark.parametrize("first_delay, second_delay", [(4, 2), (2, 4)])
@pytest.mark.parametrize("earlier_reads", [0, 5])
def test_review_retry_combines_partial_writes_only_for_matching_reads(
    deep, keep_first, first_delay, second_delay, earlier_reads
):
    deep.write_parent_rollout([_token_event(deep.at(0), 10)])
    deep.write_rollout("review", [_token_event(deep.at(0), 20)])

    def receipt(delay):
        tokens = (
            _tokens(50, cached_input_tokens=earlier_reads, writes=12)
            if delay == 2
            else _tokens(50, writes=3)
        )
        tokens["cache_write_input_tokens_reported"] = False
        return deep.receipt("review", tokens, kind="review", attempt=delay, delay=delay)

    first = receipt(first_delay)
    deep.fail()
    if not keep_first:
        first.unlink()
    receipt(second_delay)
    expected = 12 if earlier_reads == 0 else 3
    for _ in range(2):
        usage = deep.fail()["scan"]["usage"]
        assert usage["totalTokens"] == 60
        assert usage["cachedInputTokens"] == 0
        assert usage["cacheWriteInputTokens"] == expected
        assert usage["byRole"]["parent"]["cacheWriteInputTokens"] == expected
        assert usage["cacheWriteInputTokensReported"] is False
        saved = deep.stored_cost()
        assert saved["sdkObservedAt"]["thread:review"] == deep.at(4).isoformat()
        if earlier_reads == 0:
            assert saved["sdkWriteObservedAt"]["thread:review"] == deep.at(2).isoformat()
        else:
            assert "thread:review" not in saved.get("sdkWriteObservedAt", {})
