#!/usr/bin/env python3
"""
BountyHound — Standalone VPS Edition
=====================================
Everything runs on your VPS. No Vercel, no cloud, no limits.

Usage:
    python3 bountyhound.py                  # Run everything (monitor + dashboard + scanner)
    python3 bountyhound.py --monitor-only   # Just monitor platforms (no dashboard)
    python3 bountyhound.py --dashboard-only # Just the web dashboard
    python3 bountyhound.py --scan <url>     # Manual single target scan
    python3 bountyhound.py --install-tools  # Install security tools
"""

import argparse
import asyncio
import json
import logging
import os
import signal
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config.loader import load_config
from database.db import Database
from monitors.platforms import PlatformMonitor
from scanner.pipeline import ScanPipeline
from reporter.notifier import Notifier
from reporter.generator import ReportGenerator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("bountyhound")

# ─── Globals ──────────────────────────────────────────────────
config = {}
db = None
monitor = None
scanner = None
notifier = None
reporter = None
shutdown_event = threading.Event()


def install_tools():
    """Install all required security tools via Go."""
    tools = [
        "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        "github.com/projectdiscovery/katana/cmd/katana@latest",
        "github.com/ffuf/ffuf/v2@latest",
    ]
    for tool in tools:
        name = tool.split("/")[-1].split("@")[0]
        logger.info(f"Installing {name}...")
        os.system(f"go install -v {tool}")
    os.system("nuclei -update-templates")
    logger.info("All tools installed!")


def monitor_loop():
    """Background loop: check platforms every N seconds, scan new programs."""
    interval = config.get("monitoring", {}).get("interval_seconds", 60)
    logger.info(f"Monitor started — checking every {interval}s")

    while not shutdown_event.is_set():
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            loop.run_until_complete(run_monitor_cycle())
            loop.close()
        except Exception as e:
            logger.error(f"Monitor error: {e}", exc_info=True)

        shutdown_event.wait(timeout=interval)


async def run_monitor_cycle():
    """Single monitor cycle: check platforms → scan new → notify."""
    start = time.time()
    logger.info("─── Monitor cycle starting ───")

    # 1. Check all platforms
    new_programs = await monitor.check_all()

    for program in new_programs:
        # Skip if already known
        if db.is_program_known(program["id"]):
            continue

        # Save to database
        db.save_program(program)
        logger.info(f"NEW: {program['name']} ({program['platform']}) — ${program.get('max_bounty', 0):,}")

        # Notify about new program
        await notifier.notify_new_program(program)

        # Scan it
        try:
            db.update_program_status(program["id"], "scanning")
            results = await scanner.run(program)
            findings = results.get("findings", [])

            # Save findings
            for f in findings:
                f["program_id"] = program["id"]
                f["program_name"] = program["name"]
                f["created_at"] = datetime.now().isoformat()
                db.save_finding(f)

            # Save scan result
            db.save_scan(program["id"], results)
            db.update_program_status(program["id"], "scanned")

            if findings:
                # Generate report
                report_path = reporter.generate(program, findings)
                # Notify about findings
                await notifier.notify_findings(program, findings, report_path)
                logger.info(f"FOUND: {len(findings)} finding(s) for {program['name']}")
            else:
                logger.info(f"CLEAN: No findings for {program['name']}")

        except Exception as e:
            logger.error(f"Scan error for {program['name']}: {e}")
            db.update_program_status(program["id"], "error")

    duration = time.time() - start
    logger.info(f"─── Monitor cycle complete: {len(new_programs)} programs checked in {duration:.1f}s ───")


def start_dashboard():
    """Start the web dashboard on port 8080."""
    from dashboard.app import create_app
    app = create_app(db, config)
    logger.info("Dashboard starting on http://0.0.0.0:8080")
    app.run(host="0.0.0.0", port=8080, debug=False, use_reloader=False)


def handle_shutdown(signum, frame):
    logger.info("Shutting down...")
    shutdown_event.set()
    sys.exit(0)


def main():
    global config, db, monitor, scanner, notifier, reporter

    parser = argparse.ArgumentParser(description="BountyHound — Automated Bug Bounty Pipeline")
    parser.add_argument("--monitor-only", action="store_true", help="Only run platform monitor")
    parser.add_argument("--dashboard-only", action="store_true", help="Only run web dashboard")
    parser.add_argument("--scan", type=str, help="Manual scan a single target URL")
    parser.add_argument("--install-tools", action="store_true", help="Install security tools")
    parser.add_argument("--config", type=str, default="config/settings.yaml", help="Config file path")
    args = parser.parse_args()

    if args.install_tools:
        install_tools()
        return

    # Load config
    config = load_config(args.config)

    # Initialize components
    db = Database(config.get("database", {}).get("path", "data/bountyhound.db"))
    monitor = PlatformMonitor(config)
    scanner = ScanPipeline(config)
    notifier = Notifier(config)
    reporter = ReportGenerator(config)

    # Signal handlers
    signal.signal(signal.SIGINT, handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)

    # Manual scan mode
    if args.scan:
        logger.info(f"Manual scan: {args.scan}")
        program = {
            "id": "manual",
            "name": "Manual Scan",
            "platform": "manual",
            "url": args.scan,
            "scope": [{"type": "web", "target": args.scan, "eligible": True}],
        }
        loop = asyncio.new_event_loop()
        results = loop.run_until_complete(scanner.run(program))
        findings = results.get("findings", [])
        print(f"\n{'='*60}")
        print(f"RESULTS: {len(findings)} finding(s)")
        print(f"{'='*60}")
        for f in findings:
            print(f"  [{f.get('severity','?').upper()}] {f.get('name','?')}")
            print(f"    URL: {f.get('url','?')}")
            if f.get("poc"):
                print(f"    PoC: {f['poc']}")
            print()
        return

    # Dashboard only
    if args.dashboard_only:
        start_dashboard()
        return

    # Monitor only
    if args.monitor_only:
        monitor_loop()
        return

    # Full mode: dashboard + monitor
    logger.info("╔══════════════════════════════════════════╗")
    logger.info("║   BOUNTYHOUND — Standalone VPS Edition   ║")
    logger.info("║   Monitor + Scanner + Dashboard          ║")
    logger.info("╚══════════════════════════════════════════╝")

    # Start dashboard in background thread
    dash_thread = threading.Thread(target=start_dashboard, daemon=True)
    dash_thread.start()

    # Run monitor in main thread
    time.sleep(2)
    monitor_loop()


if __name__ == "__main__":
    main()
