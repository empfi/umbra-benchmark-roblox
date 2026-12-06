"""Umbra's command line: grade obfuscators with a Claude agent, score the grades, unpack packed loaders."""
import argparse

from . import __version__, agent_grades, layers, ranking


def main(argv=None):
    ap = argparse.ArgumentParser(prog="umbra", description="Umbra: an open benchmark for Lua obfuscators.")
    ap.add_argument("--version", action="version", version=f"umbra {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)
    group = {"nargs": "*", "choices": sorted(ranking.GROUPS), "metavar": "GROUP"}
    score = sub.add_parser("score", help="turn grades/*.json into results/ (no API calls, no sample is run)")
    score.add_argument("groups", help="obfuscators to score (default: every graded one)", **group)
    grade = sub.add_parser("grade", help="re-grade obfuscators with a Claude agent through the Claude API, then score")
    grade.add_argument("groups", help="obfuscators to grade (at least one)", **{**group, "nargs": "+"})
    grade.add_argument("--model", default="claude-sonnet-5-5", help="Claude model (default claude-sonnet-5-5)")
    unpack = sub.add_parser("unpack", help="unpack keyless packed loaders into layers/ (static, nothing is run)")
    unpack.add_argument("groups", help="obfuscators to unpack (at least one)", **{**group, "nargs": "+"})
    args = ap.parse_args(argv)
    if args.command == "grade":
        from . import grade as runner  # needs the anthropic package and credentials, scoring does not
        runner.main(args.groups, args.model)
        agent_grades.main()
    elif args.command == "score":
        agent_grades.main(args.groups)
    else:
        layers.main(args.groups)


if __name__ == "__main__":
    main()
