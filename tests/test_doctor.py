"""warden doctor finds ways around Warden in an agent's environment."""

from warden.doctor import run_checks


def levels(results):
    return {check.split(":")[0]: level for level, check, _ in results}


def checks(env, paths=(), status="", reachable=lambda h, p: False, home=None, tmp=None):
    def run(cmd):
        return status if cmd[1:] == ["auth", "status"] else ""

    return run_checks(env, list(paths), ("127.0.0.1", 9), network=True, run=run, reachable=reachable,
                      home=home or tmp)


def test_clean_agent_env(tmp_path):
    r = checks({"PATH": "", "WARDEN_AGENT_TOKEN": "wag_x"}, reachable=lambda h, p: h == "127.0.0.1", tmp=tmp_path)
    lv = levels(r)
    assert "FAIL" not in lv.values(), r
    assert lv["direct egress to api.github.com"] == "OK"


def test_token_in_env_fails(tmp_path):
    lv = levels(checks({"GITHUB_TOKEN": "ghp_x", "PATH": ""}, tmp=tmp_path))
    assert lv["GitHub token in environment"] == "FAIL"


def test_gh_logged_in_fails(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name, path=None: "/usr/bin/gh")
    lv = levels(checks({"PATH": ""}, status="✓ Logged in to github.com account x", tmp=tmp_path))
    assert lv["gh CLI logged in"] == "FAIL"


def test_readable_warden_files_fail(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    r = checks({"PATH": ""}, paths=[keys], tmp=tmp_path)
    assert any(level == "FAIL" and "Warden files readable" in check for level, check, _ in r)


def test_git_credentials_warn_and_egress_warn(tmp_path):
    (tmp_path / ".git-credentials").write_text("https://x:y@github.com\n")
    lv = levels(checks({"PATH": ""}, reachable=lambda h, p: True, tmp=tmp_path))
    assert lv["git credential store"] == "WARN"
    assert lv["direct egress to api.github.com"] == "WARN"


def test_unreachable_proxy_fails(tmp_path):
    lv = levels(checks({"PATH": ""}, tmp=tmp_path))
    assert lv["proxy reachable"] == "FAIL"


def test_cli_exit_code(tmp_path, capsys, monkeypatch):
    from test_cli import run, write_config

    cfg = write_config(tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test")
    code, out, _ = run(capsys, "--config", cfg, "doctor", "--offline", "--no-default-paths")
    assert code == 1 and "FAIL  GitHub token in environment" in out


def test_doctor_checks_the_separate_integrity_directory(tmp_path, capsys):
    from warden.cli import main
    from warden.slips.integrity import prepare

    data = tmp_path / "data"
    root = prepare(data)
    assert main(["doctor", "--data-dir", str(data), "--offline"]) == 1
    assert str(root) in capsys.readouterr().out
