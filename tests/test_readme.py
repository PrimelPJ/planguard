import re
import unittest
from pathlib import Path

from planguard.rules import RULES

from .helpers import make_plan

README = Path(__file__).resolve().parent.parent / "README.md"


def example_code() -> str:
    text = README.read_text(encoding="utf-8")
    section = text.split("Adding a rule", 1)[1]
    return re.search(r"```python\n(.*?)```", section, re.S).group(1)


class ReadmeExampleTest(unittest.TestCase):
    def test_add_a_rule_example_runs(self):
        before = list(RULES)
        try:
            exec(compile(example_code(), "README.md", "exec"), {})
            added = [r for r in RULES if r not in before]
            self.assertEqual(len(added), 1)
            hits = list(added[0].check(make_plan(("aws_lb_listener", "web", {"protocol": "HTTP"}))))
            self.assertEqual(len(hits), 1)
            self.assertEqual(list(added[0].check(make_plan(("aws_lb_listener", "web", {"protocol": "HTTPS"})))), [])
        finally:
            RULES[:] = before


if __name__ == "__main__":
    unittest.main()
