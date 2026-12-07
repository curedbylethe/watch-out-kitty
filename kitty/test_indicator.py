import ast
import dataclasses
import json
import pathlib
import types
import unittest

from wok_cache import CacheView, ChannelView, TelemetryCache
from wok_client import (
    ClientResult,
    Evidence,
    Finding,
    Memory,
    Status,
    Suggestions,
    Update,
    decode_reply,
    read_suggestions,
)
from wok_indicator import MAX_INDICATOR_TEXT, fit, render
from test_responses import finding as wire_finding
from test_responses import run, suggestions_body

WALL_MS = 1_700_000_000_000
NOTICE = Update("1.2.3", "https://example.invalid/kitty")
STATUS = Status(
    timestamp_ms=WALL_MS,
    cpu_usage_percent=18.0,
    cpu_updated_at_ms=WALL_MS,
    memory=Memory(total_bytes=100, used_bytes=42),
    process_count=3,
    processes_updated_at_ms=WALL_MS,
)
OFFLINE = (
    "daemon_unavailable",
    "timeout",
    "permission_denied",
    "socket_path_invalid",
    "malformed_response",
    "protocol_mismatch",
    "daemon_error",
)


def channel(state, value=None):
    return ChannelView(state, value, None, None, None, None, None, None)


def view(state, value=None, advisory=None):
    if advisory is None:
        advisory = channel("available", Suggestions(WALL_MS, WALL_MS, ()))
    return CacheView(status=channel(state, value), suggestions=advisory, revision=0)


def _finding(kind="memory", explanation="pid 42 held memory"):
    return Finding(42, 7, kind, "high", WALL_MS, explanation, Evidence(6, 120_000, None, None))


def _suggestions(count):
    return Suggestions(WALL_MS, WALL_MS, tuple(_finding() for _ in range(count)))


def fresh(count):
    return channel("available", _suggestions(count))


def stale(count):
    return channel("stale", _suggestions(count))


def status(cpu=18.0, cpu_at=WALL_MS, used=42, total=100, update=None):
    return dataclasses.replace(
        STATUS,
        cpu_usage_percent=cpu,
        cpu_updated_at_ms=cpu_at,
        memory=Memory(total_bytes=total, used_bytes=used),
        update=update,
    )


class RenderTest(unittest.TestCase):
    def test_placeholder_states(self):
        for state in ("not_refreshed", "warming_up"):
            with self.subTest(state=state):
                self.assertEqual(render(view(state)), "CPU --  RAM --")

    def test_offline_states(self):
        for state in OFFLINE:
            with self.subTest(state=state):
                self.assertEqual(render(view(state)), "wok offline")

    def test_available_rows(self):
        cases = [
            (status(), "CPU 18%  RAM 42%"),
            (status(cpu_at=None), "CPU --  RAM 42%"),
            (status(used=0, total=0), "CPU 18%  RAM --"),
            (status(total=-1), "CPU 18%  RAM --"),
        ]
        for value, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(render(view("available", value)), expected)

    def test_stale_prefixes_only_numbers(self):
        cases = [
            (status(), "CPU ~18%  RAM ~42%"),
            (status(cpu_at=None), "CPU --  RAM ~42%"),
            (status(total=0), "CPU ~18%  RAM --"),
        ]
        for value, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(render(view("stale", value)), expected)

    def test_unknown_state_or_missing_value_gives_none(self):
        self.assertIsNone(render(view("bogus", status())))
        self.assertIsNone(render(view("available")))
        self.assertIsNone(render(view("stale")))

    def test_cpu_clamps_and_rounds_half_up(self):
        cases = [(0, "0%"), (0.4, "0%"), (0.5, "1%"), (99.5, "100%"), (100.0, "100%"), (123.4, "100%"), (-3, "0%")]
        for cpu, expected in cases:
            with self.subTest(cpu=cpu):
                self.assertEqual(render(view("available", status(cpu=cpu))), f"CPU {expected}  RAM 42%")

    def test_memory_percent(self):
        cases = [((0, 0), "--"), ((1, 3), "33%"), ((100, 100), "100%"), ((3, 2), "100%")]
        for (used, total), expected in cases:
            with self.subTest(used=used, total=total):
                self.assertEqual(render(view("available", status(used=used, total=total))), f"CPU 18%  RAM {expected}")

    def test_output_is_ascii(self):
        self.assertTrue(render(view("stale", status())).isascii())

    def test_badge_table(self):
        cases = [
            (fresh(1), "CPU 18%  RAM 42%  !1"),
            (fresh(2), "CPU 18%  RAM 42%  !2"),
            (fresh(64), "CPU 18%  RAM 42%  !64"),
            (fresh(0), "CPU 18%  RAM 42%"),
            (stale(0), "CPU 18%  RAM 42%  !~0"),
            (stale(2), "CPU 18%  RAM 42%  !~2"),
            (channel("not_refreshed"), "CPU 18%  RAM 42%  !?"),
            (channel("warming_up"), "CPU 18%  RAM 42%  !?"),
            (channel("timeout"), "CPU 18%  RAM 42%  !?"),
            (channel("daemon_error"), "CPU 18%  RAM 42%  !?"),
            (channel("bogus"), "CPU 18%  RAM 42%  !?"),
            (channel("available"), "CPU 18%  RAM 42%  !?"),
            (channel("available", object()), "CPU 18%  RAM 42%  !?"),
            (channel("available", types.SimpleNamespace(findings=None)), "CPU 18%  RAM 42%  !?"),
        ]
        for advisory, expected in cases:
            with self.subTest(advisory=advisory.state, expected=expected):
                self.assertEqual(render(view("available", status(), advisory)), expected)

    def test_badge_composes_with_placeholder_and_stale_status(self):
        self.assertEqual(render(view("not_refreshed", None, fresh(2))), "CPU --  RAM --  !2")
        self.assertEqual(render(view("not_refreshed", None, channel("warming_up"))), "CPU --  RAM --  !?")
        self.assertEqual(render(view("stale", status(), fresh(2))), "CPU ~18%  RAM ~42%  !2")

    def test_offline_status_has_no_badge(self):
        for state in OFFLINE:
            with self.subTest(state=state):
                self.assertEqual(render(view(state, None, fresh(2))), "wok offline")
        self.assertIsNone(render(view("bogus", status(), fresh(2))))

    def test_worst_case_is_the_reserved_text(self):
        text = render(view("stale", status(cpu=100.0, used=100, total=100, update=NOTICE), stale(64)))
        self.assertEqual(text, MAX_INDICATOR_TEXT)
        self.assertEqual(len(MAX_INDICATOR_TEXT), 28)
        self.assertEqual(fit(MAX_INDICATOR_TEXT, len(MAX_INDICATOR_TEXT)), MAX_INDICATOR_TEXT)

    def test_marker_absent_without_a_notice(self):
        self.assertEqual(render(view("available", status())), "CPU 18%  RAM 42%")

    def test_marker_follows_the_badge(self):
        cases = [
            (fresh(0), "CPU 18%  RAM 42% ^"),
            (fresh(2), "CPU 18%  RAM 42%  !2 ^"),
            (stale(0), "CPU 18%  RAM 42%  !~0 ^"),
            (channel("warming_up"), "CPU 18%  RAM 42%  !? ^"),
        ]
        for advisory, expected in cases:
            with self.subTest(expected=expected):
                text = render(view("available", status(update=NOTICE), advisory))
                self.assertEqual(text, expected)
                self.assertTrue(text.isascii())

    def test_marker_on_a_stale_status(self):
        self.assertEqual(render(view("stale", status(update=NOTICE))), "CPU ~18%  RAM ~42% ^")

    def test_marker_needs_a_status_value(self):
        self.assertEqual(render(view("not_refreshed")), "CPU --  RAM --")
        self.assertEqual(render(view("timeout")), "wok offline")

    def test_marker_tolerates_a_value_without_the_field(self):
        value = types.SimpleNamespace(cpu_updated_at_ms=WALL_MS, cpu_usage_percent=18.0, memory=Memory(100, 42))
        self.assertEqual(render(view("available", value)), "CPU 18%  RAM 42%")

    def test_hostile_finding_text_never_reaches_the_badge(self):
        hostile = Finding(42, 7, "\x1b[31mcpu", "high", WALL_MS, "a\x00b\nc\x1b[0m�", Evidence(6, 120_000, None, None))
        advisory = channel("available", Suggestions(WALL_MS, WALL_MS, (hostile,)))
        text = render(view("available", status(), advisory))
        self.assertEqual(text, "CPU 18%  RAM 42%  !1")
        self.assertTrue(text.isprintable())


class WireBadgeTest(unittest.TestCase):
    def cache_with(self, reply, **kwargs):
        cache = TelemetryCache(monotonic_ms=lambda: 0)
        cache._ingest("status", ClientResult("available", value=status(), age_ms=0), 0)
        cache._ingest("suggestions", run(reply, read=read_suggestions, **kwargs), 0)
        return cache

    def test_decoded_reply_sets_the_count(self):
        second = wire_finding(id={"pid": 43, "start_time_secs": 8, "kind": "memory"})
        cache = self.cache_with(suggestions_body(findings=[wire_finding(), second]))
        self.assertEqual(render(cache.view()), "CPU 18%  RAM 42%  !2")

    def test_decoded_empty_reply_has_no_badge(self):
        self.assertEqual(render(self.cache_with(suggestions_body()).view()), "CPU 18%  RAM 42%")

    def test_decoded_stale_reply_keeps_its_count(self):
        cache = self.cache_with(suggestions_body(findings=[wire_finding()]), max_age_ms=500)
        self.assertEqual(render(cache.view()), "CPU 18%  RAM 42%  !~1")


class SharedCasesTest(unittest.TestCase):
    """`wok status --line` renders the same file; both must agree with it."""

    def test_wire_replies_render_the_shared_lines(self):
        cases = json.loads(pathlib.Path(__file__).with_name("indicator_cases.json").read_text())
        self.assertTrue(cases)

        def decoded(command, reply, now_ms, max_age_ms):
            if reply is None:
                return channel("daemon_unavailable")
            result = decode_reply(command, json.dumps(reply), now_ms, max_age_ms)
            return channel(result.state, result.value)

        for case in cases:
            with self.subTest(case["name"]):
                now = case["now_ms"]
                shown = CacheView(
                    status=decoded("status", case["status"], now, 3000),
                    suggestions=decoded("suggestions", case["suggestions"], now, 15000),
                    revision=0,
                )
                self.assertEqual(render(shown), case["line"])


class FitTest(unittest.TestCase):
    def test_all_or_nothing(self):
        text = "CPU 18%  RAM 42%"
        self.assertEqual(fit(text, len(text)), text)
        self.assertEqual(fit(text, len(text) + 5), text)
        self.assertIsNone(fit(text, len(text) - 1))
        self.assertIsNone(fit(text, 0))
        self.assertIsNone(fit(text, -4))
        self.assertIsNone(fit("", 0))

    def test_badge_text_uses_the_same_rule(self):
        text = "CPU 18%  RAM 42%  !2"
        self.assertEqual(fit(text, len(text)), text)
        self.assertIsNone(fit(text, len(text) - 1))


class PurityTest(unittest.TestCase):
    def test_module_has_no_kitty_import_or_io(self):
        path = pathlib.Path(__file__).with_name("wok_indicator.py")
        tree = ast.parse(path.read_text())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
        self.assertEqual(names, {"math"})
        calls = {
            node.func.id if isinstance(node.func, ast.Name) else node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, (ast.Name, ast.Attribute))
        }
        self.assertFalse(calls & {"open", "notify", "advance", "request_line", "close", "signal", "kill", "sleep"})


if __name__ == "__main__":
    unittest.main()
