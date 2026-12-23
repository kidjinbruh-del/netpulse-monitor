"""Read-only health, meta and self-test API adapters."""

from netpulse.health import report as health_report


def health_get(api, _query):
    return health_report(api.svc)


def meta(api, _query):
    legacy = getattr(api, "meta_legacy", None)
    return legacy({}) if legacy else api.meta({})


def selftest(api, _query):
    legacy = getattr(api, "selftest_legacy", None)
    return legacy({}) if legacy else api.selftest({})


health_routes = {
    "health": health_get,
    "meta": meta,
    "selftest": selftest,
}
