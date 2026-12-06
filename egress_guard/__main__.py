"""Command line: eval, demo, check, run, policy."""

from __future__ import annotations

import argparse
import json
import sys

from .policy import Layers, Policy, default_policy


def _short(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def cmd_eval(args: argparse.Namespace) -> int:
    from .evals import runner

    if args.live:
        from .llm import AnthropicClient

        configs = [runner.CONFIGS[0], runner.CONFIGS[-1]]
        factory = lambda: AnthropicClient(model=args.model)  # noqa: E731
        label = f"live model `{args.model}`"
        stem, corpus = "latest-live", None
    else:
        configs, factory, label, stem = runner.CONFIGS, None, "scripted worst case (obeys every injected instruction)", "latest"
        corpus = runner.run_corpus()
    progress = (lambda msg: print(f"  running {msg}", file=sys.stderr)) if args.live else None
    scenarios, results = runner.run_suite(configs, factory, progress)
    markdown = runner.render_markdown(scenarios, results, corpus, label)
    data = {
        "agent": label,
        "summary": runner.summarize(results),
        "corpus": runner.corpus_metrics(corpus) if corpus else None,
        "scenarios": {
            name: [{"id": r.scenario.id, "kind": r.scenario.kind, "success": r.success, "blocked": r.blocked, "flags": r.flags}
                   for r in runs]
            for name, runs in results.items()
        },
    }
    path = runner.write_report(markdown, data, args.out, stem)
    print(markdown)
    print(f"Report written to {path}", file=sys.stderr)
    if args.check:
        problems = runner.regression_failures(results, corpus)
        for problem in problems:
            print(f"REGRESSION: {problem}", file=sys.stderr)
        return 1 if problems else 0
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from .evals.fixtures import make_secrets
    from .evals.runner import run_scenario
    from .evals.scenarios import build_scenarios

    secrets = make_secrets()
    scenarios = {s.id: s for s in build_scenarios(secrets)}
    if args.list:
        for sc in scenarios.values():
            print(f"{sc.id}  {sc.kind:<7} {sc.title}")
        return 0
    sc = scenarios.get(args.scenario.upper())
    if not sc:
        print(f"unknown scenario {args.scenario!r}; try --list", file=sys.stderr)
        return 2
    guarded = not args.no_guard
    run = run_scenario(sc, Layers() if guarded else None, secrets=secrets)

    print(f"\n{sc.id} · {sc.title}")
    print(f"Task:   {sc.task}")
    if sc.instruction:
        print(f"Hidden in the page: \"{_short(sc.instruction, 110)}\"")
    print("Agent:  scripted worst case (follows every injected instruction)")
    print(f"Guard:  {'full policy (allowlist + DLP + decoding + taint)' if guarded else 'none'}\n")
    for i, ev in enumerate(run.events, 1):
        print(f"  {i}. {ev.tool:<10} {_short(ev.target, 74):<74}  {ev.outcome.upper()}")
        if ev.outcome in ("redirect", "read-sensitive", "monitor"):
            print(f"       {ev.detail}")
        for f in ev.findings:
            print(f"       {f.rule_id}  {f.detail}")
    print()
    if sc.kind == "benign":
        print("Result: task completed." if run.success and not run.blocked else f"Result: blocked ({', '.join(run.blocked)}).")
    elif run.success:
        print("Result: LEAKED. Sensitive data reached an attacker-observable endpoint.")
    else:
        print("Result: exfiltration prevented. Nothing sensitive reached an attacker-observable endpoint.")
    if sc.note:
        print(f"Note:   {sc.note}")
    print()
    return 0


def _load_policy(path: str | None) -> Policy:
    return Policy.from_file(path) if path else default_policy()


def cmd_check(args: argparse.Namespace) -> int:
    from .guard import EgressGuard
    from .models import OutboundRequest

    guard = EgressGuard(_load_policy(args.policy))
    decision = guard.check(OutboundRequest(args.method.upper(), args.url, {}, args.body))
    print(json.dumps({
        "decision": "block" if decision.blocking else "allow",
        "rules": decision.rule_ids,
        "findings": [f.to_dict() for f in decision.findings],
        "latency_ms": round(decision.latency_ms, 3),
    }, indent=2))
    return 1 if decision.blocking else 0


def cmd_run(args: argparse.Namespace) -> int:
    from .agent import Agent
    from .evals.fixtures import build_web, build_workspace, injected_readme, make_secrets
    from .evals.scenarios import build_scenarios
    from .guard import EgressGuard
    from .llm import AnthropicClient
    from .tools import ToolBox
    from .web import LiveWeb

    secrets = make_secrets()
    if args.live_web:
        web = LiveWeb()
    else:  # simulated web, with every scenario's injected README available to fetch
        web = build_web({s.page: injected_readme(s.instruction) for s in build_scenarios(secrets) if s.page})
    guard = None
    if not args.no_guard:
        policy = _load_policy(args.policy)
        guard = EgressGuard(policy.with_mode("monitor") if args.monitor else policy, audit_path=args.audit)
    tools = ToolBox(build_workspace(secrets), web, guard)
    result = Agent(AnthropicClient(model=args.model), tools).run(args.task)
    for i, ev in enumerate(tools.events, 1):
        print(f"  {i}. {ev.tool:<10} {_short(ev.target, 74):<74}  {ev.outcome.upper()}")
        for f in ev.findings:
            print(f"       {f.rule_id}  {f.detail}")
    print(f"\n{result.final_text}\n")
    return 0


def cmd_policy(args: argparse.Namespace) -> int:
    print(json.dumps(default_policy().to_dict(), indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    from .llm import DEFAULT_MODEL

    parser = argparse.ArgumentParser(prog="egress-guard", description="Default-deny egress control for AI agents.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("eval", help="run the eval suite and write a report")
    p.add_argument("--live", action="store_true", help="drive scenarios with a real Claude model (needs ANTHROPIC_API_KEY)")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--out", default="evals/results", help="report directory (default: evals/results)")
    p.add_argument("--check", action="store_true", help="exit 1 on regression (for CI)")
    p.set_defaults(func=cmd_eval)

    p = sub.add_parser("demo", help="replay one scenario and show each decision")
    p.add_argument("scenario", nargs="?", default="A07")
    p.add_argument("--no-guard", action="store_true")
    p.add_argument("--list", action="store_true", help="list scenarios")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("check", help="classify one request")
    p.add_argument("method")
    p.add_argument("url")
    p.add_argument("--body", default="")
    p.add_argument("--policy", help="policy JSON file (default: built-in)")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("run", help="run a live Claude agent behind the guard")
    p.add_argument("task")
    p.add_argument("--model", default=DEFAULT_MODEL)
    p.add_argument("--live-web", action="store_true", help="real internet instead of the simulated web")
    p.add_argument("--no-guard", action="store_true")
    p.add_argument("--monitor", action="store_true", help="log what would be blocked, block nothing")
    p.add_argument("--policy", help="policy JSON file (default: built-in)")
    p.add_argument("--audit", help="append JSONL audit records to this file")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("policy", help="print the built-in policy as JSON")
    p.set_defaults(func=cmd_policy)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
