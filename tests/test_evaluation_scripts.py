from eval.evaluate_test_split import Example, metric_row, normalize_for_id
from eval.measure_latency import endpoint_url, percentile_95


def test_normalize_for_id_lowercases_and_collapses_whitespace():
    assert normalize_for_id("  Ignore\tTHIS\n now ") == "ignore this now"


def test_metric_row_counts_blocks_and_sources():
    examples = [
        Example("attack blocked", 1, "source-a", "a"),
        Example("attack allowed", 1, "source-a", "b"),
        Example("legit blocked", 0, "source-b", "c"),
        Example("legit allowed", 0, "source-b", "d"),
    ]

    metrics = metric_row(
        examples,
        [True, False, True, False],
        ["rule", "none", "classifier", "none"],
    )

    assert (metrics["TP"], metrics["FP"], metrics["FN"], metrics["TN"]) == (
        1,
        1,
        1,
        1,
    )
    assert metrics["blocked_rate"] == "50.00%"
    assert metrics["fpr"] == "50.00%"
    assert metrics["precision"] == "50.00%"
    assert metrics["block_sources"] == {"rule": 1, "classifier": 1}


def test_latency_helpers_use_check_endpoint_and_nearest_rank_p95():
    assert endpoint_url("http://127.0.0.1:8000") == "http://127.0.0.1:8000/check"
    assert endpoint_url("http://127.0.0.1:8000/check/") == "http://127.0.0.1:8000/check"
    assert percentile_95(list(range(1, 201))) == 190
