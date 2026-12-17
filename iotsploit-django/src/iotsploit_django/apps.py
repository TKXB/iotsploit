from django.apps import AppConfig
from django.db.backends.signals import connection_created
import logging


logger = logging.getLogger(__name__)


def _configure_sqlite_connection(sender, connection, **kwargs):
    if connection.vendor != "sqlite":
        return
    with connection.cursor() as cursor:
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute("PRAGMA busy_timeout=20000;")


class IoTSploitDjangoConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "iotsploit_django"

    def ready(self):
        from django.conf import settings

        connection_created.connect(
            _configure_sqlite_connection,
            dispatch_uid="iotsploit_django_configure_sqlite_wal",
        )
        logger.info("IoTSploit runtime mode: %s", settings.IOTSPLOIT_RUNTIME)
        # Observation tables live in their own SQLAlchemy metadata, so nothing
        # else creates them. Imported here rather than at module scope because
        # this runs before the Django app registry is populated.
        from iotsploit_django.adapters.django.observation_models import initialize_observation_schema

        initialize_observation_schema()

        # Register protocol facets before any target is hydrated, or stored
        # facets load as RawFacet and typed access silently returns nothing.
        # A facet ships with the code that consumes it, so they come from
        # wherever that code lives -- doip and someip from iotsploit-protocols,
        # can still from tools/ until its client moves there too.
        from iotsploit_django.tools import can_facet  # noqa: F401
        from iotsploit_protocols.doip import facet as doip_facet  # noqa: F401
        from iotsploit_protocols.someip import facet as someip_facet  # noqa: F401

        # `iotsploit_django.models` is deliberately framework-agnostic, so
        # Django's automatic <app>.models import registers nothing. ORM models
        # that need migrations are imported here instead.
        from iotsploit_django.adapters.django.interaction import models as interaction_models  # noqa: F401
        from iotsploit_django.adapters.django import assistant  # noqa: F401
