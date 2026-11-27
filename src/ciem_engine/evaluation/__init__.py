"""
Evaluation harness: scores a run's decision records against
identity-fixtures' labels. The detection path never imports this package.
"""

from .harness import run_evaluation
from .report import render_json, render_markdown, write_reports
from .score import EvalIntegrityError

__all__ = [
    "EvalIntegrityError",
    "render_json",
    "render_markdown",
    "run_evaluation",
    "write_reports",
]
