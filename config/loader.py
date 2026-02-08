import yaml
import os
from pathlib import Path


def load_config(config_path="config/settings.yaml"):
    defaults = {
        "monitoring": {
            "interval_seconds": 60,
            "paid_only": True,
            "min_bounty": 0,
        },
        "platforms": {
            "hackerone": {"enabled": True, "username": "", "api_token": ""},
            "bugcrowd": {"enabled": True},
            "yeswehack": {"enabled": True, "api_token": ""},
            "intigriti": {"enabled": True, "api_token": ""},
        },
        "scanning": {
            "max_concurrent_scans": 3,
            "timeout_per_target_minutes": 30,
            "recon": {
                "subdomain_enum": True,
                "port_scan": True,
                "top_ports": 1000,
                "content_discovery": True,
            },
            "nuclei": {
                "severity": ["critical", "high", "medium"],
                "rate_limit": 150,
                "concurrency": 25,
            },
        },
        "notifications": {
            "email": {"enabled": False, "smtp_host": "", "smtp_port": 587, "smtp_user": "", "smtp_pass": "", "to": ""},
            "telegram": {"enabled": False, "bot_token": "", "chat_id": ""},
            "discord": {"enabled": False, "webhook_url": ""},
        },
        "reporting": {"output_dir": "./reports/"},
        "database": {"path": "data/bountyhound.db"},
    }

    path = Path(config_path)
    if path.exists():
        with open(path) as f:
            user_config = yaml.safe_load(f) or {}
        return deep_merge(defaults, user_config)

    return apply_env_overrides(defaults)


def apply_env_overrides(config):
    """Override config with environment variables."""
    env_map = {
        "H1_USERNAME": ("platforms", "hackerone", "username"),
        "H1_API_TOKEN": ("platforms", "hackerone", "api_token"),
        "YWH_API_TOKEN": ("platforms", "yeswehack", "api_token"),
        "INTIGRITI_API_TOKEN": ("platforms", "intigriti", "api_token"),
        "SMTP_HOST": ("notifications", "email", "smtp_host"),
        "SMTP_PORT": ("notifications", "email", "smtp_port"),
        "SMTP_USER": ("notifications", "email", "smtp_user"),
        "SMTP_PASS": ("notifications", "email", "smtp_pass"),
        "NOTIFY_EMAIL": ("notifications", "email", "to"),
        "TELEGRAM_BOT_TOKEN": ("notifications", "telegram", "bot_token"),
        "TELEGRAM_CHAT_ID": ("notifications", "telegram", "chat_id"),
        "DISCORD_WEBHOOK": ("notifications", "discord", "webhook_url"),
        "MONITOR_INTERVAL": ("monitoring", "interval_seconds"),
    }

    for env_key, path in env_map.items():
        val = os.environ.get(env_key)
        if val:
            obj = config
            for key in path[:-1]:
                obj = obj.setdefault(key, {})
            obj[path[-1]] = int(val) if val.isdigit() else val
            # Auto-enable section
            if len(path) >= 2 and path[0] == "notifications":
                config["notifications"][path[1]]["enabled"] = True

    return config


def deep_merge(base, override):
    result = base.copy()
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return apply_env_overrides(result)
