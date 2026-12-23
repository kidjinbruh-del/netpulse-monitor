"""Backup API adapter."""


def backup_run(api, query):
    legacy = getattr(api, "backup_run_legacy", None)
    return legacy(query) if legacy else (501, {"error": "backup adapter unavailable"})


def backup_job(api, query):
    legacy = getattr(api, "backup_job_legacy", None)
    return legacy(query) if legacy else (501, {"error": "backup adapter unavailable"})


def backup_verify(api, query):
    legacy = getattr(api, "backup_verify_legacy", None)
    return legacy(query) if legacy else (501, {"error": "backup adapter unavailable"})


def backup_list(api, query):
    legacy = getattr(api, "backup_list_legacy", None)
    return legacy(query) if legacy else {"backups": []}


def backup_status(api, query):
    legacy = getattr(api, "backup_status_list_legacy", None)
    return legacy(query) if legacy else {"backups": []}


backup_routes = {
    "run": backup_run,
    "job": backup_job,
    "verify": backup_verify,
    "list": backup_list,
    "status": backup_status,
}
