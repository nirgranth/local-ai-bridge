import argparse

import uvicorn
from pydantic import ValidationError

from .config import Settings
from .main import create_app
from .security import provision_token, read_token


def main() -> None:
    parser = argparse.ArgumentParser(prog="lab", description="Local AI Bridge management service")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="Start the loopback API")
    commands.add_parser("token", help="Print the admin token for capture by a local client")
    commands.add_parser("rotate-token", help="Replace the token while the service is stopped")
    helper = commands.add_parser("admin-helper", help="Run the elevated admin command helper")
    helper.add_argument("data_dir")
    helper_task = commands.add_parser(
        "admin-helper-task", help="Run the elevated Scheduled Task admin helper"
    )
    helper_task.add_argument("data_dir")
    install_task = commands.add_parser(
        "install-admin-task", help="Register the elevated Scheduled Task admin helper"
    )
    install_task.add_argument("data_dir")
    install_task.add_argument("user_sid", nargs="?")
    args = parser.parse_args()
    try:
        settings = Settings()
    except ValidationError:
        parser.error("Invalid settings. Check LAB_ variables and .env against .env.example.")
    try:
        if args.command == "token":
            print(read_token(settings.token_file))
        elif args.command == "rotate-token":
            provision_token(settings.token_file, replace=True)
            print("Token replaced. Restart Local AI Bridge and refresh client headers.")
        elif args.command == "admin-helper":
            from .mcp_server.admin_helper import main as helper_main

            raise SystemExit(helper_main([args.data_dir]))
        elif args.command == "admin-helper-task":
            from .mcp_server.admin_helper import main as helper_main

            raise SystemExit(helper_main(["--task", args.data_dir]))
        elif args.command == "install-admin-task":
            from .mcp_server.admin_helper import INSTALL_TASK_FLAG
            from .mcp_server.admin_helper import main as helper_main

            argv = [INSTALL_TASK_FLAG, args.data_dir]
            if args.user_sid is not None:
                argv.append(args.user_sid)
            raise SystemExit(helper_main(argv))
        else:
            uvicorn.run(
                create_app(settings),
                host=settings.host,
                port=settings.port,
                proxy_headers=False,
                access_log=False,
                server_header=False,
                ws="none",
            )
    except RuntimeError as exc:
        parser.error(str(exc))
