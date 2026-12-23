"""Authentication, session and CSRF API adapters."""


def login(api, query, body):
    login_legacy = getattr(api, "login_legacy", None)
    return login_legacy(query, body) if login_legacy else (501, {"error": "login adapter unavailable"})


def refresh(api, query):
    legacy = getattr(api, "refresh_legacy", None)
    return legacy(query) if legacy else (501, {"error": "refresh adapter unavailable"})


def logout(api, query):
    legacy = getattr(api, "logout_legacy", None)
    return legacy(query) if legacy else (501, {"error": "logout adapter unavailable"})


def sessions_get(api, query):
    legacy = getattr(api, "sessions_get_legacy", None)
    return legacy(query) if legacy else {"sessions": []}


def sessions_revoke(api, query):
    legacy = getattr(api, "sessions_revoke_legacy", None)
    return legacy(query) if legacy else {"ok": False}


auth_routes = {
    "refresh": refresh,
    "logout": logout,
    "sessions": sessions_get,
    "sessionsrevoke": sessions_revoke,
}
