import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

import vt_scrape


def make_results(malicious=0, timeout=0, unsupported=0, clean=0):
    results = {}
    for index in range(malicious):
        results[f"Mal{index}"] = {"category": "malicious", "result": f"Trojan.{index}"}
    for index in range(timeout):
        results[f"Timeout{index}"] = {"category": "timeout", "result": "Timeout"}
    for index in range(unsupported):
        results[f"Unsupported{index}"] = {"category": "type-unsupported", "result": "Unable to process file type"}
    for index in range(clean):
        results[f"Clean{index}"] = {"category": "undetected", "result": None}
    return results


class StatsFromResultsTests(unittest.TestCase):
    def test_counts_all_known_categories(self):
        stats = vt_scrape._stats_from_results(make_results(3, 1, 5, 66))
        self.assertEqual(stats["malicious"], 3)
        self.assertEqual(stats["timeout"], 1)
        self.assertEqual(stats["type-unsupported"], 5)
        self.assertEqual(stats["undetected"], 66)

    def test_suspicious_is_counted(self):
        results = {
            "S1": {"category": "suspicious", "result": "Suspicious"},
            "S2": {"category": "suspicious", "result": "Suspicious"},
            "C1": {"category": "undetected", "result": None},
        }
        stats = vt_scrape._stats_from_results(results)
        self.assertEqual(stats["suspicious"], 2)
        selected_stats, _ = vt_scrape._select_capture([{"stats": stats, "results": results, "order": 0}])
        self.assertEqual(selected_stats["suspicious"], 2)

    def test_unknown_category_with_unable_is_unsupported(self):
        results = {"X": {"category": "weird", "result": "Unable to process file type"}}
        stats = vt_scrape._stats_from_results(results)
        self.assertEqual(stats["type-unsupported"], 1)

    def test_unknown_category_without_unable_is_undetected(self):
        results = {"X": {"category": "weird", "result": "No threat"}}
        stats = vt_scrape._stats_from_results(results)
        self.assertEqual(stats["undetected"], 1)


class CaptureSelectionTests(unittest.TestCase):
    def test_consistent_stats_are_kept(self):
        results = make_results(3, 1, 5, 66)
        stats = vt_scrape._stats_from_results(results)
        self.assertTrue(vt_scrape._stats_consistent(stats, results))

    def test_mismatched_stats_are_recomputed_from_results(self):
        results = make_results(1, 3, 10, 61)
        stale_stats = {"malicious": 3, "timeout": 1, "type-unsupported": 5}
        selected_stats, selected_results = vt_scrape._select_capture([
            {"stats": stale_stats, "results": results, "order": 0},
        ])
        self.assertEqual(selected_stats, vt_scrape._stats_from_results(results))
        self.assertEqual(selected_stats["malicious"], 1)
        self.assertEqual(selected_results, results)

    def test_partial_results_do_not_override_summary(self):
        results = {"OnlyOne": {"category": "malicious", "result": "Trojan"}}
        stats = {"malicious": 3, "undetected": 72}
        selected_stats, selected_results = vt_scrape._select_capture([
            {"stats": stats, "results": results, "order": 0},
        ])
        self.assertEqual(selected_stats["malicious"], 3)
        self.assertEqual(selected_results, results)

    def test_full_results_win_over_stats_only(self):
        results = make_results(1, 0, 0, 11)
        selected_stats, selected_results = vt_scrape._select_capture([
            {"stats": {"malicious": 3, "undetected": 72}, "results": {}, "order": 0},
            {"stats": vt_scrape._stats_from_results(results), "results": results, "order": 1},
        ])
        self.assertEqual(selected_stats["malicious"], 1)
        self.assertEqual(selected_results, results)

    def test_results_from_multiple_responses_are_merged(self):
        first = {
            "A": {"category": "malicious", "result": "A"},
            "B": {"category": "malicious", "result": "B"},
        }
        second = {
            "B": {"category": "malicious", "result": "B2"},
            "C": {"category": "malicious", "result": "C"},
        }
        selected_stats, selected_results = vt_scrape._select_capture([
            {"stats": {"malicious": 2}, "results": first, "order": 0},
            {"stats": {"malicious": 2}, "results": second, "order": 1},
        ])
        self.assertEqual(set(selected_results), {"A", "B", "C"})
        self.assertEqual(selected_results["B"]["result"], "B2")
        self.assertEqual(selected_stats["malicious"], 2)


if __name__ == "__main__":
    unittest.main()
