import asyncio
import json
import logging
import os
import re
import shutil
import tempfile
from datetime import datetime
from pathlib import Path

logger = logging.getLogger("bountyhound.scanner")


class ScanPipeline:
    def __init__(self, config):
        self.config = config
        self.scan_config = config.get("scanning", {})
        self.timeout = self.scan_config.get("timeout_per_target_minutes", 30) * 60

    async def run(self, program):
        start = datetime.now()
        work_dir = Path(tempfile.mkdtemp(prefix="bh-"))

        try:
            targets = self._parse_scope(program.get("scope", []))
            results = {
                "scan_start": start.isoformat(),
                "subdomains": [],
                "live_hosts": [],
                "findings": [],
                "technologies": {},
            }

            if not targets["domains"] and not targets["wildcards"] and not targets["urls"]:
                logger.info("No targets in scope")
                return results

            # ─── Subdomain Enumeration ────────────────────────
            if targets["wildcards"] and self.scan_config.get("recon", {}).get("subdomain_enum", True):
                for domain in targets["wildcards"]:
                    subs = await self._run_subfinder(domain, work_dir)
                    results["subdomains"].extend(subs)
                    logger.info(f"Subdomains for {domain}: {len(subs)}")

            # Merge all targets
            all_hosts = set(targets["domains"])
            all_hosts.update(results["subdomains"])
            for url in targets["urls"]:
                host = re.sub(r'https?://', '', url).split('/')[0].split(':')[0]
                all_hosts.add(host)

            if not all_hosts:
                return results

            targets_file = work_dir / "targets.txt"
            targets_file.write_text("\n".join(all_hosts))

            # ─── HTTP Probing ─────────────────────────────────
            live_hosts = await self._run_httpx(targets_file, work_dir)
            results["live_hosts"] = live_hosts
            logger.info(f"Live hosts: {len(live_hosts)}")

            if not live_hosts:
                return results

            live_urls = [h["url"] for h in live_hosts]
            live_file = work_dir / "live.txt"
            live_file.write_text("\n".join(live_urls))

            # ─── Port Scanning ────────────────────────────────
            if self.scan_config.get("recon", {}).get("port_scan", True):
                ports = await self._run_naabu(targets_file, work_dir)
                if ports:
                    logger.info(f"Open ports found: {len(ports)}")

            # ─── Nuclei Scanning ──────────────────────────────
            nuclei_findings = await self._run_nuclei(live_file, work_dir)
            results["findings"].extend(nuclei_findings)

            # ─── Subdomain Takeover ───────────────────────────
            takeover_findings = await self._run_takeover_check(targets_file, work_dir)
            results["findings"].extend(takeover_findings)

            # ─── CORS Checks ─────────────────────────────────
            cors_findings = await self._check_cors(live_urls)
            results["findings"].extend(cors_findings)

            # ─── Sensitive Files ──────────────────────────────
            sensitive_findings = await self._check_sensitive_files(live_urls)
            results["findings"].extend(sensitive_findings)

            # Deduplicate
            results["findings"] = self._dedupe(results["findings"])
            results["scan_end"] = datetime.now().isoformat()
            results["scan_duration_seconds"] = (datetime.now() - start).total_seconds()

            logger.info(f"Scan complete: {len(results['findings'])} findings in {results['scan_duration_seconds']:.0f}s")
            return results

        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    # ─── Tool Wrappers ────────────────────────────────────────

    async def _run_subfinder(self, domain, work_dir):
        out = work_dir / f"subs_{domain.replace('.', '_')}.txt"
        try:
            proc = await asyncio.create_subprocess_shell(
                f"subfinder -d {domain} -all -silent -o {out} 2>/dev/null",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=120)
            if out.exists():
                return [s.strip() for s in out.read_text().strip().split("\n") if s.strip()]
        except Exception as e:
            logger.error(f"subfinder error: {e}")
        return []

    async def _run_httpx(self, targets_file, work_dir):
        out = work_dir / "httpx.jsonl"
        try:
            proc = await asyncio.create_subprocess_shell(
                f"httpx -l {targets_file} -silent -status-code -tech-detect -title -json -o {out} 2>/dev/null",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=180)
            hosts = []
            if out.exists():
                for line in out.read_text().strip().split("\n"):
                    if not line.strip():
                        continue
                    try:
                        d = json.loads(line)
                        hosts.append({
                            "url": d.get("url", ""),
                            "status_code": d.get("status_code", 0),
                            "title": d.get("title", ""),
                            "tech": d.get("tech", []),
                        })
                    except:
                        pass
            return hosts
        except Exception as e:
            logger.error(f"httpx error: {e}")
        return []

    async def _run_naabu(self, targets_file, work_dir):
        out = work_dir / "ports.txt"
        top_ports = self.scan_config.get("recon", {}).get("top_ports", 1000)
        try:
            proc = await asyncio.create_subprocess_shell(
                f"naabu -list {targets_file} -top-ports {top_ports} -silent -o {out} 2>/dev/null",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=300)
            if out.exists():
                return [p.strip() for p in out.read_text().strip().split("\n") if p.strip()]
        except Exception as e:
            logger.error(f"naabu error: {e}")
        return []

    async def _run_nuclei(self, live_file, work_dir):
        out = work_dir / "nuclei.jsonl"
        severity = ",".join(self.scan_config.get("nuclei", {}).get("severity", ["critical", "high", "medium"]))
        rate = self.scan_config.get("nuclei", {}).get("rate_limit", 150)
        conc = self.scan_config.get("nuclei", {}).get("concurrency", 25)
        findings = []

        try:
            proc = await asyncio.create_subprocess_shell(
                f"nuclei -l {live_file} -severity {severity} -rate-limit {rate} -concurrency {conc} -json -o {out} -silent 2>/dev/null",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
            if out.exists():
                for line in out.read_text().strip().split("\n"):
                    if not line.strip():
                        continue
                    try:
                        d = json.loads(line)
                        findings.append({
                            "type": "nuclei",
                            "template_id": d.get("template-id", ""),
                            "name": d.get("info", {}).get("name", ""),
                            "severity": d.get("info", {}).get("severity", "unknown"),
                            "host": d.get("host", ""),
                            "url": d.get("matched-at", ""),
                            "description": d.get("info", {}).get("description", ""),
                            "poc": d.get("curl-command", ""),
                            "reference": d.get("info", {}).get("reference", []),
                        })
                    except:
                        pass
        except Exception as e:
            logger.error(f"nuclei error: {e}")

        logger.info(f"Nuclei: {len(findings)} finding(s)")
        return findings

    async def _run_takeover_check(self, targets_file, work_dir):
        out = work_dir / "takeover.jsonl"
        findings = []
        try:
            proc = await asyncio.create_subprocess_shell(
                f"nuclei -l {targets_file} -t takeover/ -json -o {out} -silent 2>/dev/null",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(proc.communicate(), timeout=300)
            if out.exists():
                for line in out.read_text().strip().split("\n"):
                    if not line.strip():
                        continue
                    try:
                        d = json.loads(line)
                        findings.append({
                            "type": "subdomain_takeover",
                            "severity": "high",
                            "name": f"Subdomain Takeover - {d.get('info', {}).get('name', '')}",
                            "host": d.get("host", ""),
                            "url": d.get("matched-at", ""),
                            "description": "Possible subdomain takeover detected",
                            "poc": "",
                        })
                    except:
                        pass
        except Exception as e:
            logger.error(f"takeover check error: {e}")
        return findings

    async def _check_cors(self, urls):
        findings = []
        import aiohttp
        test_origins = ["https://evil.com", "null"]

        async with aiohttp.ClientSession() as session:
            for url in urls[:20]:
                for origin in test_origins:
                    try:
                        async with session.get(
                            url, headers={"Origin": origin},
                            timeout=aiohttp.ClientTimeout(total=8),
                            allow_redirects=True, ssl=False,
                        ) as resp:
                            acao = resp.headers.get("access-control-allow-origin", "")
                            acac = resp.headers.get("access-control-allow-credentials", "")
                            if acao and (acao == origin or acao == "*"):
                                is_crit = acac.lower() == "true" and acao != "*"
                                findings.append({
                                    "type": "cors_misconfiguration",
                                    "severity": "high" if is_crit else "medium",
                                    "name": f"CORS Misconfiguration — {'Credentials Allowed' if is_crit else 'Origin Reflected'}",
                                    "host": url, "url": url,
                                    "description": f"Server reflects origin '{origin}'" + (" with credentials" if is_crit else ""),
                                    "poc": f'curl -sI -H "Origin: {origin}" {url} | grep -i access-control',
                                })
                                break
                    except:
                        continue
        return findings

    async def _check_sensitive_files(self, urls):
        findings = []
        import aiohttp
        checks = [
            ("/.env", "Environment File Exposed", "high"),
            ("/.git/HEAD", "Git Repository Exposed", "high"),
            ("/.git/config", "Git Config Exposed", "high"),
            ("/actuator/env", "Spring Actuator Env Exposed", "critical"),
            ("/actuator", "Spring Actuator Exposed", "high"),
            ("/server-status", "Apache Server Status", "medium"),
            ("/phpinfo.php", "PHP Info Exposed", "medium"),
            ("/swagger-ui.html", "Swagger UI Exposed", "low"),
            ("/api-docs", "API Docs Exposed", "low"),
            ("/wp-json/wp/v2/users", "WordPress User Enum", "medium"),
            ("/.DS_Store", "DS_Store Exposed", "low"),
            ("/debug", "Debug Endpoint", "medium"),
        ]

        async with aiohttp.ClientSession() as session:
            for base_url in urls[:15]:
                for path, name, severity in checks:
                    try:
                        url = f"{base_url.rstrip('/')}{path}"
                        async with session.get(
                            url, timeout=aiohttp.ClientTimeout(total=5),
                            allow_redirects=True, ssl=False,
                        ) as resp:
                            if resp.status != 200:
                                continue
                            ct = resp.headers.get("content-type", "")
                            body = await resp.text()

                            # Validate it's a real finding
                            if path == "/.env" and "=" in body and any(k in body for k in ["DB_", "API_", "SECRET", "KEY"]):
                                pass
                            elif path.startswith("/.git") and ("ref:" in body or "[core]" in body or "[remote" in body):
                                pass
                            elif "actuator" in path and "json" in ct:
                                pass
                            elif "text/html" in ct and path not in ["/swagger-ui.html", "/phpinfo.php"]:
                                continue
                            elif len(body) < 10:
                                continue
                            else:
                                if path in ["/.env", "/.git/HEAD", "/.git/config"]:
                                    continue

                            findings.append({
                                "type": "sensitive_exposure",
                                "severity": severity,
                                "name": name,
                                "host": base_url, "url": url,
                                "description": f"{name} at {url}",
                                "poc": f'curl -s "{url}"',
                            })
                    except:
                        continue
        return findings

    # ─── Helpers ──────────────────────────────────────────────

    def _parse_scope(self, scope):
        targets = {"domains": [], "wildcards": [], "ips": [], "urls": []}
        for item in scope:
            if not item.get("eligible", True):
                continue
            t = item.get("target", "").strip()
            if not t:
                continue
            if t.startswith("*."):
                targets["wildcards"].append(t[2:])
                targets["domains"].append(t[2:])
            elif t.startswith("http"):
                targets["urls"].append(t)
                host = re.sub(r'https?://', '', t).split('/')[0].split(':')[0]
                targets["domains"].append(host)
            elif "." in t:
                targets["domains"].append(t)
        return targets

    def _dedupe(self, findings):
        seen = set()
        result = []
        for f in findings:
            key = f"{f.get('type')}:{f.get('host')}:{f.get('name')}"
            if key not in seen:
                seen.add(key)
                result.append(f)
        return result
