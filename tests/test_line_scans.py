"""Tests for the per-line lookups that read the lines above a line."""

import re
from unittest.mock import Mock, patch

from mbake.utils.line_utils import LineUtils


def test_recipe_prefix_at_each_line():
    lines = ["a:", ".RECIPEPREFIX = >", "b:", ".RECIPEPREFIX := +", "c:"]

    prefixes = [LineUtils.get_active_recipe_prefix(lines, i) for i in range(-1, 6)]

    assert prefixes == ["\t", "\t", "\t", ">", ">", "+", "+"]


def test_conditional_depth_at_each_line():
    lines = [
        "endif",
        "ifeq (a,b)",
        "  ifneq (a,b)",
        "else",
        "  endif",
        "endif",
        "x = 1",
    ]

    depths = [LineUtils.get_conditional_depth(i, lines) for i in range(-1, 8)]

    assert depths == [0, 0, 0, 1, 2, 2, 1, 0, 0]


def test_lookups_follow_changed_lines():
    lines = ["ifeq (a,b)", ".RECIPEPREFIX = >", "x = 1"]
    assert LineUtils.get_conditional_depth(2, lines) == 1
    assert LineUtils.get_active_recipe_prefix(lines, 2) == ">"

    lines[:2] = ["y = 1", "z = 1"]

    assert LineUtils.get_conditional_depth(2, lines) == 0
    assert LineUtils.get_active_recipe_prefix(lines, 2) == "\t"


def test_conditional_depth_reads_each_line_once():
    lines = [f"DEPTH_{i} = {i}" for i in range(200)]
    pattern = Mock(wraps=LineUtils.CONDITIONAL_START_PATTERN)

    with patch.object(LineUtils, "CONDITIONAL_START_PATTERN", pattern):
        for i in range(len(lines)):
            LineUtils.get_conditional_depth(i, lines)

    assert pattern.match.call_count == len(lines)


def test_recipe_prefix_reads_each_line_once():
    lines = [f"PREFIX_{i} = {i}" for i in range(200)]

    with patch("mbake.utils.line_utils.re", Mock(wraps=re)) as regex:
        for i in range(len(lines)):
            LineUtils.get_active_recipe_prefix(lines, i)

    assert regex.match.call_count == len(lines)
