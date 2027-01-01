"""Tests for the dataset download command while the datasets are withdrawn."""

from __future__ import annotations

import sys

import pytest

from security_gym.scripts import download as dl


def _no_network(*args: object, **kwargs: object) -> None:
    raise AssertionError("the download command must not open a network connection")


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["list"],
        ["download"],
        ["download", "--tag", "v0.3.3"],
        ["download", "--data-dir", "somewhere"],
    ],
)
def test_cli_exits_nonzero_with_notice(
    argv: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path,
) -> None:
    monkeypatch.setattr(dl, "_safe_urlopen", _no_network)
    monkeypatch.setattr(sys, "argv", ["security-gym", *argv])
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        dl.main()

    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert "temporarily unavailable" in captured.err
    assert captured.out == ""
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("func", [dl.list_datasets, dl.download])
def test_functions_exit_nonzero_without_network(
    func,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(dl, "_safe_urlopen", _no_network)

    with pytest.raises(SystemExit) as excinfo:
        func()

    assert excinfo.value.code == 1
    assert "temporarily unavailable" in capsys.readouterr().err


def test_datasets_are_marked_unavailable() -> None:
    assert dl.DATASETS_AVAILABLE is False
    assert "personal data" in dl.UNAVAILABLE_MESSAGE
