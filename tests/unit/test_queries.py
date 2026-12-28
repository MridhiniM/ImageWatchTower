"""Overview grouping. ChangeRows here are SYNTHETIC test values."""

from imgwatch.api.queries import ChangeRow, ImageChanges, ImageName, split_changes

IMG = ImageName(1, "docker.io/library/python", "sha256:" + "a" * 64, "linux/amd64", "3.13")


def row(n: int, alert: bool, event: str = "NEW") -> ChangeRow:
    return ChangeRow(
        event,
        "database_changed",
        "Medium",
        f"CVE-2026-{n:04d}",
        [(f"pkg{n}", "1.0")],
        [],
        False,
        None,
        None,
        alert,
        "live",
        False,
    )


def test_attention_first_in_full_rest_capped() -> None:
    rows = [row(i, alert=i < 3) for i in range(25)]
    attention, other = split_changes([ImageChanges(IMG, rows)], limit=10)
    assert [r.vuln_id for r in attention[0].rows] == [
        "CVE-2026-0000",
        "CVE-2026-0001",
        "CVE-2026-0002",
    ]
    (o,) = other
    assert len(o.rows) == 10 and o.hidden_rows == 12
    assert o.rows[0].vuln_id == "CVE-2026-0003"  # keeps the incoming (most serious first) order


def test_resolved_is_never_urgent() -> None:
    attention, other = split_changes([ImageChanges(IMG, [row(1, alert=True, event="RESOLVED")])])
    assert attention == [] and other[0].hidden_rows == 0


def test_nothing_urgent() -> None:
    attention, other = split_changes([ImageChanges(IMG, [row(i, alert=False) for i in range(4)])])
    assert attention == [] and len(other[0].rows) == 4
