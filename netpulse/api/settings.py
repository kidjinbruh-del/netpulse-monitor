"""Settings API adapter."""


def settings_get(api, query):
    legacy = getattr(api, "settings_get_legacy", None)
    return legacy(query) if legacy else {"error": "settings adapter unavailable"}


def settings_post(api, query):
    legacy = getattr(api, "settings_post_legacy", None)
    return legacy(query) if legacy else (501, {"error": "settings adapter unavailable"})


settings_routes = {
    "settings_get": settings_get,
    "settings_post": settings_post,
}
