"""Root Shadow313 CLI routes QTE commands without booting the security kernel."""

from shadow313.cli.main import build_parser, main


def test_agent_positional_goal_routes_to_quantum_planner(monkeypatch):
    captured = {}

    def fake_quantum_main(argv):
        captured["argv"] = argv
        return 17

    monkeypatch.setattr("shadow313.quantum_platform.cli.main", fake_quantum_main)

    assert main(["agent", "factor 21"]) == 17
    assert captured["argv"] == ["agent", "factor 21"]


def test_run_command_routes_backend_and_shots(monkeypatch):
    captured = {}

    def fake_quantum_main(argv):
        captured["argv"] = argv
        return 0

    monkeypatch.setattr("shadow313.quantum_platform.cli.main", fake_quantum_main)

    assert main(
        ["run", "generate 8 quantum random bits", "--backend", "aer", "--shots", "512"]
    ) == 0
    assert captured["argv"] == [
        "run",
        "generate 8 quantum random bits",
        "--backend",
        "aer",
        "--shots",
        "512",
    ]


def test_qte_subcommand_defaults_to_status(monkeypatch):
    captured = {}

    def fake_quantum_main(argv):
        captured["argv"] = argv
        return 0

    monkeypatch.setattr("shadow313.quantum_platform.cli.main", fake_quantum_main)

    assert main(["qte"]) == 0
    assert captured["argv"] == ["status"]


def test_existing_agent_flags_remain_supported_by_parser():
    args = build_parser().parse_args(["agent", "--plan", "quick_vuln"])
    assert args.command == "agent"
    assert args.goal == ""
    assert args.plan == "quick_vuln"
