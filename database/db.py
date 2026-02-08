import sqlite3
import json
import os
from datetime import datetime
from pathlib import Path


class Database:
    def __init__(self, db_path="data/bountyhound.db"):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_tables()

    def _init_tables(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS programs (
                id TEXT PRIMARY KEY,
                platform TEXT,
                name TEXT,
                handle TEXT,
                url TEXT,
                paid INTEGER DEFAULT 1,
                min_bounty REAL DEFAULT 0,
                max_bounty REAL DEFAULT 0,
                launched_at TEXT,
                scope TEXT DEFAULT '[]',
                status TEXT DEFAULT 'new',
                first_seen TEXT,
                last_checked TEXT
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id TEXT,
                program_name TEXT,
                type TEXT,
                severity TEXT,
                name TEXT,
                host TEXT,
                url TEXT,
                description TEXT,
                poc TEXT,
                template_id TEXT,
                submitted INTEGER DEFAULT 0,
                created_at TEXT,
                FOREIGN KEY (program_id) REFERENCES programs(id)
            );
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_id TEXT,
                scan_start TEXT,
                scan_end TEXT,
                duration_seconds REAL,
                subdomains_found INTEGER DEFAULT 0,
                live_hosts INTEGER DEFAULT 0,
                findings_count INTEGER DEFAULT 0,
                results TEXT DEFAULT '{}',
                FOREIGN KEY (program_id) REFERENCES programs(id)
            );
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            CREATE INDEX IF NOT EXISTS idx_findings_program ON findings(program_id);
            CREATE INDEX IF NOT EXISTS idx_programs_status ON programs(status);
        """)
        self.conn.commit()

    def save_program(self, program):
        self.conn.execute("""
            INSERT OR REPLACE INTO programs (id, platform, name, handle, url, paid, min_bounty, max_bounty, launched_at, scope, status, first_seen, last_checked)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            program["id"], program.get("platform", ""), program.get("name", ""),
            program.get("handle", ""), program.get("url", ""),
            1 if program.get("paid", True) else 0,
            program.get("min_bounty", 0), program.get("max_bounty", 0),
            program.get("launched_at", ""), json.dumps(program.get("scope", [])),
            program.get("status", "new"), datetime.now().isoformat(), datetime.now().isoformat(),
        ))
        self.conn.commit()

    def is_program_known(self, program_id):
        row = self.conn.execute("SELECT 1 FROM programs WHERE id = ?", (program_id,)).fetchone()
        return row is not None

    def update_program_status(self, program_id, status):
        self.conn.execute("UPDATE programs SET status = ?, last_checked = ? WHERE id = ?",
                          (status, datetime.now().isoformat(), program_id))
        self.conn.commit()

    def save_finding(self, finding):
        self.conn.execute("""
            INSERT INTO findings (program_id, program_name, type, severity, name, host, url, description, poc, template_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            finding.get("program_id", ""), finding.get("program_name", ""),
            finding.get("type", ""), finding.get("severity", "info"),
            finding.get("name", ""), finding.get("host", ""),
            finding.get("url", ""), finding.get("description", ""),
            finding.get("poc", ""), finding.get("template_id", ""),
            finding.get("created_at", datetime.now().isoformat()),
        ))
        self.conn.commit()

    def save_scan(self, program_id, results):
        self.conn.execute("""
            INSERT INTO scans (program_id, scan_start, scan_end, duration_seconds, subdomains_found, live_hosts, findings_count, results)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            program_id, results.get("scan_start", ""), results.get("scan_end", ""),
            results.get("scan_duration_seconds", 0),
            len(results.get("subdomains", [])), len(results.get("live_hosts", [])),
            len(results.get("findings", [])), json.dumps(results, default=str),
        ))
        self.conn.commit()

    def get_stats(self):
        stats = {}
        stats["total_programs"] = self.conn.execute("SELECT COUNT(*) FROM programs").fetchone()[0]
        stats["scanned_programs"] = self.conn.execute("SELECT COUNT(*) FROM programs WHERE status = 'scanned'").fetchone()[0]
        stats["total_findings"] = self.conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        stats["critical"] = self.conn.execute("SELECT COUNT(*) FROM findings WHERE severity = 'critical'").fetchone()[0]
        stats["high"] = self.conn.execute("SELECT COUNT(*) FROM findings WHERE severity = 'high'").fetchone()[0]
        stats["medium"] = self.conn.execute("SELECT COUNT(*) FROM findings WHERE severity = 'medium'").fetchone()[0]
        stats["low"] = self.conn.execute("SELECT COUNT(*) FROM findings WHERE severity = 'low'").fetchone()[0]
        stats["total_scans"] = self.conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]

        # Bounty estimate
        bounty_map = {"critical": 15000, "high": 5000, "medium": 1500, "low": 300}
        stats["estimated_bounty"] = sum(stats.get(s, 0) * v for s, v in bounty_map.items())

        # Platform breakdown
        rows = self.conn.execute("SELECT platform, COUNT(*) as cnt FROM programs GROUP BY platform").fetchall()
        stats["platforms"] = {r["platform"]: r["cnt"] for r in rows}

        return stats

    def get_recent_programs(self, limit=20):
        rows = self.conn.execute(
            "SELECT * FROM programs ORDER BY first_seen DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_recent_findings(self, limit=50):
        rows = self.conn.execute(
            "SELECT * FROM findings ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_findings_for_program(self, program_id):
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE program_id = ? ORDER BY created_at DESC", (program_id,)
        ).fetchall()
        return [dict(r) for r in rows]
