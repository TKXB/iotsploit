from __future__ import annotations

from celery import shared_task

# Ensure Celery app is configured (broker/result backend from Django settings)
# before defining tasks with `@shared_task`.
from iotsploit_django.tasks.celery_app import app as _celery_app  # noqa: F401


@shared_task(
    bind=True,
    max_retries=3,
    name="iotsploit_django.tasks.legacy_tasks_impl.run_fuzzing_campaign",
)
def run_fuzzing_campaign(self, campaign_id, campaign_config):
    """Celery wrapper around the runtime-neutral campaign owner."""
    from iotsploit_django.tools.iot_fuzzer_manager import IoTFuzzerManager

    return IoTFuzzerManager.get_instance().run_campaign(campaign_id, campaign_config)


__all__ = ["run_fuzzing_campaign"]
