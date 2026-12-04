# Copyright 2026 Facet contributors
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="facet", description="Facet - governed Postgres for AI tools")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_server = sub.add_parser("server", help="Run control plane + gateway (OSS all-in-one)")
    p_server.add_argument("--host", default=os.environ.get("FACET_HOST", "127.0.0.1"))
    p_server.add_argument("--port", type=int, default=int(os.environ.get("FACET_PORT", "8080")))
    p_server.add_argument("--demo", action="store_true", help="Bootstrap demo schema on FACET_DSN")
    p_server.add_argument("--data-dir", default=os.environ.get("FACET_DATA", "data"))
    p_server.add_argument("--dsn", default=os.environ.get("FACET_DSN"))

    p_start = sub.add_parser("start", help="Run API + control-plane UI together (one terminal)")
    p_start.add_argument("--host", default=os.environ.get("FACET_HOST", "127.0.0.1"))
    p_start.add_argument("--port", type=int, default=int(os.environ.get("FACET_PORT", "8080")))
    p_start.add_argument("--ui-port", type=int, default=int(os.environ.get("FACET_UI_PORT", "3000")))
    p_start.add_argument("--data-dir", default=os.environ.get("FACET_DATA", "data"))
    p_start.add_argument("--dsn", default=os.environ.get("FACET_DSN"))
    p_start.add_argument(
        "--ui-dir",
        default=os.environ.get("FACET_UI_DIR"),
        help="Path to apps/control-plane (auto-detected when omitted)",
    )

    p_gw = sub.add_parser("gateway", help="Run headless gateway")
    p_gw.add_argument("--config", default="facet.yaml")
    p_gw.add_argument("--connect", default=None, help="Cloud connect token")
    p_gw.add_argument("--stdio", action="store_true")
    p_gw.add_argument("--host", default="127.0.0.1")
    p_gw.add_argument("--port", type=int, default=8081)
    p_gw.add_argument("--dsn", default=os.environ.get("FACET_DSN"))

    p_boot = sub.add_parser("bootstrap-demo", help="Create demo tables + native policies on Postgres")
    p_boot.add_argument(
        "--dsn",
        default=os.environ.get("FACET_DSN", "postgresql://postgres@127.0.0.1:5432/facet_demo"),
    )

    p_export = sub.add_parser("export", help="Export config bundle as YAML")
    p_export.add_argument("--out", default="-")

    p_apply = sub.add_parser("apply", help="Apply YAML config bundle")
    p_apply.add_argument("file")

    args = parser.parse_args(argv)

    if args.cmd == "server":
        _run_server(args)
    elif args.cmd == "start":
        _run_start(args)
    elif args.cmd == "gateway":
        _run_gateway(args)
    elif args.cmd == "bootstrap-demo":
        _bootstrap(args)
    elif args.cmd == "export":
        _export(args)
    elif args.cmd == "apply":
        _apply(args)
    else:
        parser.error(f"unknown command {args.cmd}")


def _repo_root() -> Path:
    env = os.environ.get("FACET_ROOT")
    if env:
        return Path(env).resolve()
    # facet_server/cli.py → server/src/facet_server → repo root (../../..)
    here = Path(__file__).resolve()
    for parent in [here.parents[i] for i in range(2, min(6, len(here.parents)))]:
        if (parent / "apps" / "control-plane" / "package.json").is_file():
            return parent
    cwd = Path.cwd()
    if (cwd / "apps" / "control-plane" / "package.json").is_file():
        return cwd
    return cwd


def _control_plane_dir(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    root = _repo_root()
    candidate = root / "apps" / "control-plane"
    if (candidate / "package.json").is_file():
        return candidate
    raise SystemExit(
        "Could not find apps/control-plane. Set FACET_UI_DIR or FACET_ROOT, "
        "or run from a Facet checkout / Homebrew prefix."
    )


def _run_start(args: argparse.Namespace) -> None:
    import threading

    import uvicorn

    from facet_server.api.app import create_app

    # Business Postgres is linked in the UI onboarding. FACET_DSN remains an
    # optional pre-seed / ops override; it is not required to launch.
    dsn = args.dsn or os.environ.get("FACET_DSN")

    ui_dir = _control_plane_dir(args.ui_dir)
    if not (ui_dir / "node_modules").is_dir():
        print(f"Installing UI dependencies in {ui_dir} …", file=sys.stderr)
        subprocess.run(["npm", "ci"], cwd=ui_dir, check=True)

    api_url = f"http://{args.host}:{args.port}"
    if dsn:
        os.environ.setdefault("FACET_DSN", dsn)
    os.environ["NEXT_PUBLIC_API_URL"] = api_url
    os.environ.setdefault(
        "FACET_CORS_ORIGINS",
        f"http://127.0.0.1:{args.ui_port},http://localhost:{args.ui_port}",
    )

    app = create_app(Path(args.data_dir), dsn=dsn, demo=False)
    config = uvicorn.Config(app, host=args.host, port=args.port, log_level="info")
    server = uvicorn.Server(config)

    def _serve() -> None:
        server.run()

    thread = threading.Thread(target=_serve, name="facet-api", daemon=True)
    thread.start()

    env = os.environ.copy()
    ui = subprocess.Popen(
        ["npm", "run", "dev", "--", "-H", "127.0.0.1", "-p", str(args.ui_port)],
        cwd=ui_dir,
        env=env,
    )

    def _stop(*_a: object) -> None:
        server.should_exit = True
        if ui.poll() is None:
            ui.terminate()
            try:
                ui.wait(timeout=5)
            except subprocess.TimeoutExpired:
                ui.kill()

    signal.signal(signal.SIGINT, lambda *_: (_stop(), sys.exit(0)))
    signal.signal(signal.SIGTERM, lambda *_: (_stop(), sys.exit(0)))

    print(f"API  → {api_url}", file=sys.stderr)
    print(f"UI   → http://127.0.0.1:{args.ui_port}", file=sys.stderr)
    if not dsn:
        print("Link your Postgres in the UI onboarding (no FACET_DSN needed).", file=sys.stderr)
    print("Stop with Ctrl+C", file=sys.stderr)

    try:
        while thread.is_alive() and ui.poll() is None:
            time.sleep(0.4)
    except KeyboardInterrupt:
        pass
    finally:
        _stop()
    if ui.returncode not in (0, None, -signal.SIGTERM):
        raise SystemExit(ui.returncode or 1)


def _run_server(args: argparse.Namespace) -> None:
    import uvicorn

    from facet_server.api.app import create_app

    demo = bool(args.demo)
    dsn = args.dsn or os.environ.get("FACET_DSN")
    app = create_app(Path(args.data_dir), dsn=dsn, demo=demo)
    print(
        f"Facet listening on http://{args.host}:{args.port}"
        + (f"  dsn={dsn}" if dsn else "")
        + ("  [demo]" if demo else ""),
        file=sys.stderr,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


def _run_gateway(args: argparse.Namespace) -> None:
    import asyncio

    from facet_gateway.mcp.server import McpGateway

    from facet_server.runtime import build_runtime

    async def run() -> None:
        rt = await build_runtime(Path("data"), dsn=args.dsn, demo=False)
        principal = rt.store.principal_from_user("admin", client="stdio")
        assert principal
        mcp = McpGateway(rt.engine, principal)
        if args.connect:
            # Verification uses Cloud's ConnectEnrollment plugin when installed.
            # Pure OSS installs only echo the token; they cannot mint Cloud enrollments.
            from facet_ext.loader import instantiate_plugins

            plugins = instantiate_plugins()
            enrollment = plugins.get("connect_enrollment")
            if enrollment is not None:
                claims = enrollment.verify_token(args.connect)
                if not claims:
                    print("Invalid Cloud connect token", file=sys.stderr)
                    raise SystemExit(2)
                print(
                    f"Cloud enrollment ok workspace={claims.get('workspace_id')} "
                    f"gateway={claims.get('gateway_id')}",
                    file=sys.stderr,
                )
            else:
                print(
                    f"Cloud connect token received: {args.connect[:8]}… "
                    "(install facet-cloud plugins to verify signatures)",
                    file=sys.stderr,
                )
        if args.stdio:
            print(json.dumps({"tools": [t["name"] for t in mcp.list_tools()]}), flush=True)
            for line in sys.stdin:
                line = line.strip()
                if not line:
                    continue
                req = json.loads(line)
                result = await mcp.call_tool(req.get("name", "list_tables"), req.get("arguments") or {})
                print(json.dumps(result, default=str), flush=True)
            return
        import uvicorn
        from facet_gateway.http.app import create_gateway_app

        async def resolve(token):
            return principal

        app = create_gateway_app(rt.engine, resolve)
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")

    asyncio.run(run())


def _bootstrap(args: argparse.Namespace) -> None:
    import asyncio

    from facet_server.demo.bootstrap_pg import bootstrap_demo_database

    result = asyncio.run(bootstrap_demo_database(args.dsn, apply_native=True))
    print(json.dumps({k: v for k, v in result.items() if k != "native_sql"}, indent=2))
    print("\n-- native SQL applied --\n")
    print(result["native_sql"])


def _export(args: argparse.Namespace) -> None:
    import yaml

    from facet_server.demo.data import demo_bundle

    text = yaml.safe_dump(demo_bundle().model_dump(), sort_keys=False)
    if args.out == "-":
        print(text)
    else:
        Path(args.out).write_text(text)


def _apply(args: argparse.Namespace) -> None:
    import yaml
    from facet_core.policy.model import ConfigBundle

    data = yaml.safe_load(Path(args.file).read_text())
    bundle = ConfigBundle.model_validate(data)
    out = Path("data") / f"{bundle.workspace.workspace_id}.bundle.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(bundle.model_dump_json(indent=2))
    print(f"Applied bundle → {out}")


if __name__ == "__main__":
    main()
