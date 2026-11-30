from aegis.discovery import protect, retention


def make_runs(runs_dir, n):
    names = [f"202611{(i // 24) + 1:02d}T{i % 24:02d}0000Z" for i in range(n)]
    for name in names:
        (runs_dir / name).mkdir(parents=True)
        (runs_dir / name / "snapshot.json").write_text("{}")
    return names


def test_keeps_newest_20_and_deletes_the_rest(tmp_path):
    names = make_runs(tmp_path, 25)
    deleted = retention.prune(tmp_path)
    assert deleted == names[:5]
    assert sorted(p.name for p in tmp_path.iterdir()) == names[5:]


def test_pinned_and_evidence_runs_are_never_deleted(tmp_path):
    names = make_runs(tmp_path, 25)
    protect.pin(tmp_path / names[0], reason="showcase")
    protect.protect(tmp_path / names[1], "evidence", ref="ledger-entry-1")
    deleted = retention.prune(tmp_path)
    assert deleted == names[2:5]
    assert (tmp_path / names[0]).exists()
    assert (tmp_path / names[1]).exists()


def test_unreadable_marker_counts_as_protected(tmp_path):
    names = make_runs(tmp_path, 21)
    (tmp_path / names[0] / protect.MARKER).write_text("{not json")
    assert retention.prune(tmp_path) == []
    assert (tmp_path / names[0]).exists()


def test_non_run_folders_are_left_alone(tmp_path):
    make_runs(tmp_path, 22)
    (tmp_path / "notes").mkdir()
    (tmp_path / "keep-me.txt").write_text("x")
    retention.prune(tmp_path)
    assert (tmp_path / "notes").exists()
    assert (tmp_path / "keep-me.txt").exists()


def test_unpin_keeps_evidence_references(tmp_path):
    (run := tmp_path / "20261130T000000Z").mkdir()
    protect.pin(run)
    protect.protect(run, "evidence", ref="ledger-entry-7")
    protect.unpin(run)
    assert [e["kind"] for e in protect.entries(run)] == ["evidence"]
    assert protect.is_protected(run)


def test_unpin_of_only_pin_unprotects(tmp_path):
    (run := tmp_path / "20261130T000000Z").mkdir()
    protect.pin(run)
    protect.unpin(run)
    assert not protect.is_protected(run)
    assert not (run / protect.MARKER).exists()


def test_protect_is_idempotent(tmp_path):
    (run := tmp_path / "20261130T000000Z").mkdir()
    protect.protect(run, "evidence", ref="e1")
    protect.protect(run, "evidence", ref="e1")
    assert len(protect.entries(run)) == 1


def test_fewer_than_20_runs_deletes_nothing(tmp_path):
    make_runs(tmp_path, 5)
    assert retention.prune(tmp_path) == []
