"""Command line: python -m sentinel_move_check --workspace <resource id> | --from-dir <folder>"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .checks import LEVELS, run_all
from .collect import collect_live, export_commands, load_export
from .report import HEADINGS, to_json, to_markdown


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel-move-check",
        description="List what changes or breaks when a Microsoft Sentinel workspace moves to the Defender portal. Read-only.",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--workspace", metavar="RESOURCE_ID", help="the workspace's full Azure resource ID; read live with your az login")
    source.add_argument("--from-dir", metavar="FOLDER", help="a folder of JSON files saved with --print-export-commands")
    source.add_argument("--print-export-commands", metavar="RESOURCE_ID", help="print the az commands that save everything this tool reads")
    parser.add_argument("--out", metavar="FILE", help="write the Markdown report here (default: print it)")
    parser.add_argument("--json", metavar="FILE", help="also write the findings as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if args.print_export_commands:
        print(export_commands(args.print_export_commands))
        return 0
    try:
        ws = load_export(args.from_dir) if args.from_dir else collect_live(args.workspace)
    except (ValueError, FileNotFoundError, RuntimeError) as error:
        print(f"sentinel-move-check: {error}", file=sys.stderr)
        return 2
    findings = run_all(ws)
    markdown = to_markdown(ws, findings)
    if args.out:
        Path(args.out).write_text(markdown, encoding="utf-8")
    else:
        print(markdown)
    if args.json:
        Path(args.json).write_text(to_json(ws, findings), encoding="utf-8")
    summary = ", ".join(f"{sum(1 for f in findings if f.level == level)} {HEADINGS[level].lower()}" for level in LEVELS)
    print(f"{ws.name}: {summary}.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
