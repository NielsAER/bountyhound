import aiohttp
import asyncio
import base64
import logging
import re
from datetime import datetime

logger = logging.getLogger("bountyhound.monitors")

RECENT_HOURS = 72


def is_recent(date_str, hours=RECENT_HOURS):
    if not date_str:
        return True
    try:
        dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        return (datetime.now(dt.tzinfo) - dt).total_seconds() < hours * 3600
    except:
        return True


class PlatformMonitor:
    def __init__(self, config):
        self.config = config
        self.platforms_config = config.get("platforms", {})

    async def check_all(self):
        tasks = []
        if self.platforms_config.get("hackerone", {}).get("enabled", True):
            tasks.append(self._fetch_hackerone())
        if self.platforms_config.get("bugcrowd", {}).get("enabled", True):
            tasks.append(self._fetch_bugcrowd())
        if self.platforms_config.get("yeswehack", {}).get("enabled", True):
            tasks.append(self._fetch_yeswehack())
        if self.platforms_config.get("intigriti", {}).get("enabled", True):
            tasks.append(self._fetch_intigriti())

        results = await asyncio.gather(*tasks, return_exceptions=True)
        programs = []
        for r in results:
            if isinstance(r, list):
                programs.extend(r)
            elif isinstance(r, Exception):
                logger.error(f"Platform error: {r}")
        
        logger.info(f"Total: {len(programs)} new program(s) across all platforms")
        return programs

    async def _fetch_hackerone(self):
        programs = []
        h1 = self.platforms_config.get("hackerone", {})
        username = h1.get("username", "")
        token = h1.get("api_token", "")

        async with aiohttp.ClientSession() as session:
            # Authenticated API
            if username and token:
                try:
                    auth = base64.b64encode(f"{username}:{token}".encode()).decode()
                    async with session.get(
                        "https://api.hackerone.com/v1/hackers/programs?page[size]=100&filter[submission_state][]=open&sort=-started_accepting_at",
                        headers={"Authorization": f"Basic {auth}", "Accept": "application/json"},
                        timeout=aiohttp.ClientTimeout(total=15),
                    ) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            for item in data.get("data", []):
                                attrs = item.get("attributes", {})
                                if not attrs.get("offers_bounties"):
                                    continue
                                handle = attrs.get("handle", item.get("id", ""))
                                program = {
                                    "id": f"h1-{handle}",
                                    "platform": "hackerone",
                                    "name": attrs.get("name", "Unknown"),
                                    "handle": handle,
                                    "url": f"https://hackerone.com/{handle}",
                                    "paid": True,
                                    "min_bounty": 0,
                                    "max_bounty": 0,
                                    "launched_at": attrs.get("started_accepting_at", ""),
                                    "scope": [],
                                    "status": "new",
                                }
                                if is_recent(program["launched_at"]):
                                    program["scope"] = await self._fetch_h1_scope(session, handle, auth)
                                    programs.append(program)
                except Exception as e:
                    logger.error(f"[H1 API] {e}")

            # Public fallback
            try:
                async with session.get(
                    "https://hackerone.com/opportunities/all/search?ordering=started_accepting_at+DESC&limit=30&asset_types=URL,WILDCARD,API",
                    headers={"Accept": "application/json"},
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for item in data.get("data", []):
                            if not item.get("offers_bounties"):
                                continue
                            handle = item.get("handle", "")
                            pid = f"h1-{handle}"
                            if any(p["id"] == pid for p in programs):
                                continue
                            program = {
                                "id": pid,
                                "platform": "hackerone",
                                "name": item.get("name", "Unknown"),
                                "handle": handle,
                                "url": f"https://hackerone.com/{handle}",
                                "paid": True,
                                "min_bounty": item.get("minimum_bounty", 0) or 0,
                                "max_bounty": item.get("maximum_bounty", 0) or 0,
                                "launched_at": item.get("started_accepting_at", ""),
                                "scope": [],
                                "status": "new",
                            }
                            if is_recent(program["launched_at"]):
                                programs.append(program)
            except Exception as e:
                logger.error(f"[H1 Public] {e}")

        logger.info(f"[HackerOne] {len(programs)} program(s)")
        return programs

    async def _fetch_h1_scope(self, session, handle, auth):
        try:
            async with session.get(
                f"https://api.hackerone.com/v1/hackers/programs/{handle}/structured_scopes?page[size]=100",
                headers={"Authorization": f"Basic {auth}", "Accept": "application/json"},
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status != 200:
                    return []
                data = await resp.json()
                return [
                    {
                        "type": self._norm_scope_type(item.get("attributes", {}).get("asset_type", "")),
                        "target": item.get("attributes", {}).get("asset_identifier", ""),
                        "eligible": item.get("attributes", {}).get("eligible_for_bounty", False),
                    }
                    for item in data.get("data", [])
                ]
        except:
            return []

    async def _fetch_bugcrowd(self):
        programs = []
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "https://bugcrowd.com/programs.json?sort[]=promoted-desc&sort[]=starts-desc&hidden[]=false&vdp[]=false",
                    headers={"Accept": "application/json", "User-Agent": "BountyHound/1.0"},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        items = data.get("programs", data if isinstance(data, list) else [])
                        for item in items:
                            code = item.get("code", item.get("program_url", ""))
                            reward = item.get("reward_range", item.get("max_payout", ""))
                            is_paid = bool(reward and str(reward) != "$0" and str(reward) != "0")
                            if not is_paid:
                                continue
                            max_bounty = 0
                            if isinstance(reward, str):
                                amounts = re.findall(r'\$?([\d,]+)', reward)
                                if amounts:
                                    max_bounty = int(amounts[-1].replace(",", "")) if amounts else 0
                            elif isinstance(reward, (int, float)):
                                max_bounty = int(reward)
                            programs.append({
                                "id": f"bc-{code}",
                                "platform": "bugcrowd",
                                "name": item.get("name", "Unknown"),
                                "handle": code,
                                "url": f"https://bugcrowd.com/{code}",
                                "paid": True,
                                "min_bounty": 0,
                                "max_bounty": max_bounty,
                                "launched_at": item.get("starts_at", ""),
                                "scope": [],
                                "status": "new",
                            })
        except Exception as e:
            logger.error(f"[Bugcrowd] {e}")
        logger.info(f"[Bugcrowd] {len(programs)} program(s)")
        return programs

    async def _fetch_yeswehack(self):
        programs = []
        ywh = self.platforms_config.get("yeswehack", {})
        token = ywh.get("api_token", "")

        try:
            headers = {"Accept": "application/json"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "https://api.yeswehack.com/programs?page=1&nb_results=50&ordering=-bounty_min",
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for item in data.get("items", []):
                            if not item.get("bounty"):
                                continue
                            slug = item.get("slug", "")
                            scope = [
                                {"type": "web" if "http" in (s.get("scope", "") or "").lower() else "other",
                                 "target": s.get("scope", ""), "eligible": s.get("in_scope", True)}
                                for s in item.get("scopes", [])
                            ]
                            programs.append({
                                "id": f"ywh-{slug}",
                                "platform": "yeswehack",
                                "name": item.get("title", "Unknown"),
                                "handle": slug,
                                "url": f"https://yeswehack.com/programs/{slug}",
                                "paid": True,
                                "min_bounty": item.get("bounty_min", 0) or 0,
                                "max_bounty": item.get("bounty_max", 0) or 0,
                                "launched_at": item.get("public_start_date", ""),
                                "scope": scope,
                                "status": "new",
                            })
        except Exception as e:
            logger.error(f"[YesWeHack] {e}")
        logger.info(f"[YesWeHack] {len(programs)} program(s)")
        return programs

    async def _fetch_intigriti(self):
        programs = []
        ig = self.platforms_config.get("intigriti", {})
        token = ig.get("api_token", "")
        if not token:
            return []

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "https://api.intigriti.com/external/researcher/v1/programs",
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        items = data if isinstance(data, list) else data.get("records", [])
                        for item in items:
                            ch = item.get("companyHandle", item.get("handle", ""))
                            ph = item.get("handle", "")
                            mb = item.get("maxBounty", {})
                            max_bounty = mb.get("value", 0) if isinstance(mb, dict) else 0
                            if not max_bounty:
                                continue
                            scope = []
                            for d in item.get("domains", item.get("inScope", [])):
                                if isinstance(d, str):
                                    scope.append({"type": "web", "target": d, "eligible": True})
                                elif isinstance(d, dict):
                                    scope.append({"type": "web", "target": d.get("endpoint", d.get("content", "")), "eligible": True})
                            programs.append({
                                "id": f"ig-{ch}-{ph}",
                                "platform": "intigriti",
                                "name": item.get("name", "Unknown"),
                                "handle": f"{ch}/{ph}",
                                "url": f"https://app.intigriti.com/researcher/programs/{ch}/{ph}/detail",
                                "paid": True,
                                "min_bounty": item.get("minBounty", {}).get("value", 0) if isinstance(item.get("minBounty"), dict) else 0,
                                "max_bounty": max_bounty,
                                "launched_at": item.get("createdAt", ""),
                                "scope": scope,
                                "status": "new",
                            })
        except Exception as e:
            logger.error(f"[Intigriti] {e}")
        logger.info(f"[Intigriti] {len(programs)} program(s)")
        return programs

    @staticmethod
    def _norm_scope_type(raw):
        lower = (raw or "").lower()
        if any(k in lower for k in ["url", "web", "domain"]):
            return "web"
        if "api" in lower:
            return "api"
        if "wildcard" in lower:
            return "wildcard"
        return "other"
