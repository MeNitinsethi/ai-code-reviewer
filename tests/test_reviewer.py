import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.reviewer import SAMPLE_BAD_CODE, markdown_report, review_source

def rules(review): return {f.rule for f in review.findings}

class TestReviewer(unittest.TestCase):
    def test_sample_flags_security_and_style(self):
        r = review_source(SAMPLE_BAD_CODE, "bad.py")
        self.assertTrue({"security-eval","security-shell","security-pickle",
                         "hardcoded-secret","mutable-default","bare-except",
                         "unused-import","naming"} <= rules(r))
        self.assertLess(r.score, 50)
    def test_clean_code_scores_100(self):
        r = review_source('def add(a, b):\n    """Add."""\n    return a + b\n')
        self.assertEqual(r.findings, []); self.assertEqual(r.score, 100)
    def test_syntax_error_is_critical(self):
        r = review_source("def broken(:\n")
        self.assertEqual(r.findings[0].rule, "syntax-error")
        self.assertEqual(r.findings[0].severity, "critical")
    def test_complexity_detected(self):
        branches = "\n".join(f"    if x == {i}: return {i}" for i in range(12))
        r = review_source(f"def classify(x):\n{branches}\n    return -1\n")
        self.assertIn("complexity", rules(r))
    def test_used_import_not_flagged(self):
        r = review_source("import json\n\ndef dump(x):\n    return json.dumps(x)\n")
        self.assertNotIn("unused-import", rules(r))
    def test_shell_true_flagged(self):
        r = review_source("import subprocess\nsubprocess.run('ls', shell=True)\n")
        self.assertIn("security-shell", rules(r))
    def test_class_naming_and_counts(self):
        r = review_source("class my_widget:\n    pass\n")
        self.assertIn("naming", rules(r)); self.assertEqual(r.classes, 1)
    def test_markdown_report_shape(self):
        report = markdown_report(review_source(SAMPLE_BAD_CODE, "bad.py"))
        self.assertIn("# Code Review", report); self.assertIn("CRITICAL", report)
        self.assertIn("Suggestion:", report)
    def test_findings_sorted_by_severity(self):
        r = review_source(SAMPLE_BAD_CODE)
        order = ["critical","high","medium","low","info"]
        ranks = [order.index(f.severity) for f in r.findings]
        self.assertEqual(ranks, sorted(ranks))

if __name__ == "__main__": unittest.main()
