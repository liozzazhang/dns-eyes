"""Tests for dns_eyes.utils — leaf utility modules."""

from __future__ import annotations


def test_detail_clip():
    from dns_eyes.utils.detail_clip import clip_detail

    assert clip_detail("hello world", 5) == "hello"
    assert clip_detail("hello", 10) == "hello"
    assert clip_detail("hello", 0) == "hello"
    assert clip_detail(None, 5) == ""


def test_term_out_badges():
    from dns_eyes.utils.term_out import fail_badge, ok_badge

    ok = ok_badge(None)
    assert "OK" in ok
    fail = fail_badge(None)
    assert "FAIL" in fail


def test_short_probe_hostname():
    from dns_eyes.utils.term_out import short_probe_hostname

    assert short_probe_hostname("probe01.sjc.example.com") == "probe01"
    assert short_probe_hostname("") == ""
    assert short_probe_hostname("short") == "short"


def test_probe_session_noise():
    from dns_eyes.utils.probe_session_noise import strip_ssh_session_stderr_noise

    assert strip_ssh_session_stderr_noise(None) == ""
    assert strip_ssh_session_stderr_noise("") == ""
    noisy = "id: cannot find name for group ID 1234\nreal error here"
    cleaned = strip_ssh_session_stderr_noise(noisy)
    assert "real error here" in cleaned
    assert "cannot find name" not in cleaned


def test_nios_cli_assert_status():
    from dns_eyes.utils.nios_cli_assert import nios_show_status_ok

    good = "Grid Status: Running\nHA Status: Active\nHostname: ns101\nGrid Master: gm.example.com"
    assert nios_show_status_ok(good) is True
    assert nios_show_status_ok("") is False
    assert nios_show_status_ok("something random") is False


def test_nios_cli_assert_bgp():
    from dns_eyes.utils.nios_cli_assert import nios_bgp_output_failed, nios_bgp_show_table_ok

    assert nios_bgp_output_failed("bgpd process is not running") is True
    assert nios_bgp_output_failed("BGP table version is 1") is False
    assert nios_bgp_show_table_ok("BGP table version is 1\nNetwork  Next Hop") is True


def test_nios_cli_assert_bfd():
    from dns_eyes.utils.nios_cli_assert import nios_bfd_output_failed, nios_show_bfd_ok

    assert nios_bfd_output_failed("bfd process is not running") is True
    good_bfd = "OutAddr  NeighAddr  State  Int  HolDown\n192.0.2.10  192.0.2.10  Up  100  300"
    assert nios_show_bfd_ok(good_bfd) is True
    assert nios_show_bfd_ok("") is False


def test_progress_tracker():
    import io

    from dns_eyes.utils.progress import ProgressTracker

    buf = io.StringIO()
    pt = ProgressTracker(total=3, stream=buf)
    pt.tick("step 1")
    pt.tick("step 2")
    output = buf.getvalue()
    assert "[1/3]" in output
    assert "[2/3]" in output


def test_make_debug_logger():
    import io

    from dns_eyes.utils.progress import make_debug_logger

    buf = io.StringIO()
    logger = make_debug_logger(True, stream=buf)
    logger("test message")
    assert "[debug]" in buf.getvalue()

    buf2 = io.StringIO()
    silent = make_debug_logger(False, stream=buf2)
    silent("should not appear")
    assert buf2.getvalue() == ""
