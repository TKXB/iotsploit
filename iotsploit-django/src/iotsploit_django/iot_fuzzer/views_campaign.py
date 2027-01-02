from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.http import HttpRequest
import json
import logging
import uuid

from iotsploit_django.iot_fuzzer.service import (
    IoTFuzzerManager,
)
from iotsploit_django.iot_fuzzer.http import method_not_allowed, parse_json_body
from iotsploit_core.ports.resource_lease import ResourceBusyError
from iotsploit_django.composition_root import wiring
from iotsploit_django.tools.iot_protocol_runtime import MonitorObservationRecorder
from iotsploit_django.tools.monitor_compat import LEGACY_MONITOR_ID, flatten_mcu_core, legacy_plan

# Import Django models

logger = logging.getLogger(__name__)

# Campaign Control Endpoints

def list_monitors(request: HttpRequest):
    """Every monitor kind with its settings schema; choices such as probes are live."""
    if request.method != "GET":
        return method_not_allowed("GET")
    return JsonResponse({"status": "success", "monitors": wiring.get_monitor_service().describe()})


@csrf_exempt
def describe_monitor(request: HttpRequest, kind: str):
    """One kind's settings given the values chosen so far, e.g. the targets on a probe."""
    if request.method != "POST":
        return method_not_allowed("POST")
    try:
        data = parse_json_body(request)
        values = data.get("values", {}) if isinstance(data, dict) else None
        if not isinstance(values, dict):
            raise ValueError("values must be an object")
        described = wiring.get_monitor_service().describe_kind(
            kind, values, owner=f"monitor settings {uuid.uuid4()}")
    except json.JSONDecodeError:
        return JsonResponse({"status": "error", "message": "Invalid JSON format"}, status=400)
    except ResourceBusyError as exc:
        return JsonResponse({"status": "error", "message": str(exc)}, status=409)
    except ValueError as exc:
        return JsonResponse({"status": "error", "message": str(exc)}, status=400)
    return JsonResponse({"status": "success", "monitor": described})


@csrf_exempt
def check_mcu_core(request: HttpRequest):
    """Read the configured MCU core once without starting a campaign."""
    return check_monitor(request, "mcu_core")


@csrf_exempt
def check_monitor(request: HttpRequest, kind: str):
    """Take one observation from one monitor without starting a campaign.

    The body is a plan entry (``{"monitor": {"kind", "resource", ...}}``). For
    ``mcu_core`` the pre-plan shape (``probe_serial``, ``target_device``) is
    still accepted and answered with the flat observation it used to get.
    """
    if request.method != "POST":
        return method_not_allowed("POST")
    try:
        data = parse_json_body(request)
        if not isinstance(data, dict):
            return JsonResponse(
                {"status": "error", "message": "Invalid JSON format: expected object"},
                status=400,
            )
        raw = data.get("monitor", data)
        legacy = kind == "mcu_core" and isinstance(raw, dict) and "resource" not in raw
        if legacy:
            raw = legacy_plan(raw)[0]
        if not isinstance(raw, dict):
            raise ValueError("monitor must be an object")
        raw = {**raw, "kind": raw.get("kind", kind)}
        if raw["kind"] != kind:
            raise ValueError(f"This endpoint checks {kind} monitors, not {raw['kind']}")
        service = wiring.get_monitor_service()
        [entry] = service.plan([raw])
    except json.JSONDecodeError:
        return JsonResponse({"status": "error", "message": "Invalid JSON format"}, status=400)
    except (TypeError, ValueError) as exc:
        return JsonResponse({"status": "error", "message": str(exc)}, status=400)

    try:
        observation = service.check(entry, owner=f"manual check {uuid.uuid4()}")
    except ResourceBusyError as exc:
        return JsonResponse({"status": "error", "message": str(exc)}, status=409)
    except Exception as exc:
        logger.error("%s check failed: %s", kind, exc)
        return JsonResponse(
            {"status": "error", "message": f"{_check_label(kind)} check failed: {exc}"},
            status=503,
        )
    if entry.target_id:
        try:
            from iotsploit_django.adapters.django.observation_repository import ObservationRepository

            recorder = MonitorObservationRecorder(
                ObservationRepository(), campaign_id=f"manual-{uuid.uuid4()}", entry=entry,
            )
            recorder.observe_sample(observation)
            recorder.finish()
        except Exception as exc:
            logger.warning("Target-history recording unavailable: %s", exc)
    return JsonResponse({
        "status": "success",
        "monitor": {
            "id": LEGACY_MONITOR_ID if legacy else entry.name,
            "kind": kind,
            "observation": flatten_mcu_core(observation) if legacy else observation,
        },
    })


def _check_label(kind: str) -> str:
    return "MCU core" if kind == "mcu_core" else f"{kind} monitor"

@csrf_exempt
def start_campaign(request: HttpRequest):
    """
    POST /api/iot-fuzzer/testing/campaign/start/
    Start a new fuzzing campaign with provided configuration
    Supports test_group_ids parameter for group-based filtering
    """
    if request.method != 'POST':
        return method_not_allowed("POST")

    try:
        data = parse_json_body(request)

        # Ensure data is a dictionary
        if not isinstance(data, dict):
            return JsonResponse({
                "status": "error",
                "message": "Invalid JSON format: expected object"
            }, status=400)

        campaign_config = data.get('campaign_config', {})

        # Extract and validate test_group_ids if provided
        test_group_ids = campaign_config.get('test_group_ids', [])
        if test_group_ids:
            logger.info(f"Starting campaign with test groups: {test_group_ids}")

        fuzzer_manager = IoTFuzzerManager.get_instance()
        campaign_id = fuzzer_manager.start_campaign(campaign_config)

        # Get enhanced campaign information
        campaign_state = fuzzer_manager.get_campaign_state(campaign_id)

        # Prepare enhanced response with strategy statistics
        response_data = {
            "status": "success",
            "campaign_id": campaign_id,
            "message": "Campaign started successfully"
        }

        # The manager creates one row per runtime UUID before scheduling work.
        try:
            from iotsploit_django.adapters.django.iot_fuzzer.models import FuzzingCampaign
            db_campaign = FuzzingCampaign.objects.get(campaign_uuid=campaign_id)
            response_data["db_campaign_id"] = db_campaign.id
        except Exception as e:
            logger.warning(f"Unable to resolve persisted campaign: {e}")

        # Add strategy statistics if available
        if campaign_state:
            strategy_distribution = campaign_state.get('strategy_distribution', {})
            response_data.update({
                "strategy_statistics": {
                    "bit_level_rules": strategy_distribution.get('bit_level', 0),
                    "field_level_rules": strategy_distribution.get('field_level', 0),
                    "total_rules": strategy_distribution.get('total_rules', 0),
                    "total_test_cases": strategy_distribution.get('total_test_cases', 0)
                },
                "test_groups_processed": len(test_group_ids),
                "fuzzing_engine_available": campaign_state.get('fuzzing_engine_available', False)
            })

        return JsonResponse(response_data)

    except json.JSONDecodeError:
        return JsonResponse({
            "status": "error",
            "message": "Invalid JSON format"
        }, status=400)
    except ValueError as e:
        # Handle validation errors as bad requests
        logger.error(f"Validation error starting campaign: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Validation error: {str(e)}"
        }, status=400)
    except Exception as e:
        logger.error(f"Error starting campaign: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to start campaign: {str(e)}"
        }, status=500)

@csrf_exempt
def stop_campaign(request: HttpRequest):
    """
    POST /api/iot-fuzzer/testing/campaign/stop/
    Stop a running fuzzing campaign
    """
    if request.method != 'POST':
        return method_not_allowed("POST")

    try:
        data = parse_json_body(request)
        campaign_id = data.get('campaign_id')

        if not campaign_id:
            return JsonResponse({
                "status": "error",
                "message": "Campaign ID is required"
            }, status=400)

        fuzzer_manager = IoTFuzzerManager.get_instance()
        result = fuzzer_manager.stop_campaign(campaign_id)

        return JsonResponse({
            "status": "success",
            "result": result,
            "message": "Campaign stopped successfully"
        })

    except json.JSONDecodeError:
        return JsonResponse({
            "status": "error",
            "message": "Invalid JSON format"
        }, status=400)
    except Exception as e:
        logger.error(f"Error stopping campaign: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to stop campaign: {str(e)}"
        }, status=500)

@csrf_exempt
def pause_campaign(request: HttpRequest):
    """
    POST /api/iot-fuzzer/testing/campaign/pause/
    Pause a running fuzzing campaign
    """
    if request.method != 'POST':
        return method_not_allowed("POST")

    try:
        data = parse_json_body(request)
        campaign_id = data.get('campaign_id')

        if not campaign_id:
            return JsonResponse({
                "status": "error",
                "message": "Campaign ID is required"
            }, status=400)

        fuzzer_manager = IoTFuzzerManager.get_instance()
        result = fuzzer_manager.pause_campaign(campaign_id)

        return JsonResponse({
            "status": "success",
            "result": result,
            "message": "Campaign paused successfully"
        })

    except json.JSONDecodeError:
        return JsonResponse({
            "status": "error",
            "message": "Invalid JSON format"
        }, status=400)
    except Exception as e:
        logger.error(f"Error pausing campaign: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to pause campaign: {str(e)}"
        }, status=500)

@csrf_exempt
def reset_campaign(request: HttpRequest):
    """
    POST /api/iot-fuzzer/testing/campaign/reset/
    Reset a fuzzing campaign state
    """
    if request.method != 'POST':
        return method_not_allowed("POST")

    try:
        data = parse_json_body(request)
        campaign_id = data.get('campaign_id')

        if not campaign_id:
            return JsonResponse({
                "status": "error",
                "message": "Campaign ID is required"
            }, status=400)

        fuzzer_manager = IoTFuzzerManager.get_instance()
        result = fuzzer_manager.reset_campaign(campaign_id)

        return JsonResponse({
            "status": "success",
            "result": result,
            "message": "Campaign reset successfully"
        })

    except json.JSONDecodeError:
        return JsonResponse({
            "status": "error",
            "message": "Invalid JSON format"
        }, status=400)
    except Exception as e:
        logger.error(f"Error resetting campaign: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to reset campaign: {str(e)}"
        }, status=500)

def list_campaigns(request: HttpRequest):
    """
    GET /api/iot-fuzzer/testing/campaigns/
    List persisted fuzzing campaigns with both numeric DB ID and runtime UUID.
    """
    if request.method != "GET":
        return method_not_allowed("GET")

    try:
        raw_limit = request.GET.get("limit", "50")
        try:
            limit = int(raw_limit)
        except (TypeError, ValueError):
            return JsonResponse(
                {"status": "error", "message": "limit must be an integer"},
                status=400,
            )
        limit = max(1, min(limit, 200))
        status_filter = (request.GET.get("status") or "").strip()

        from iotsploit_django.adapters.django.iot_fuzzer.models import FuzzingCampaign

        qs = FuzzingCampaign.objects.all().order_by("-created_at")
        if status_filter:
            qs = qs.filter(status=status_filter)

        total_count = qs.count()
        rows = qs[:limit]
        campaigns = [
            {
                "db_campaign_id": c.id,
                "campaign_uuid": c.campaign_uuid,
                "name": c.name,
                "status": c.status,
                "protocol_type": c.protocol_type,
                "total_cases": c.total_cases,
                "passed_cases": c.passed_cases,
                "failed_cases": c.failed_cases,
                "created_at": c.created_at.isoformat() if c.created_at else None,
                "started_at": c.started_at.isoformat() if c.started_at else None,
                "completed_at": c.completed_at.isoformat() if c.completed_at else None,
            }
            for c in rows
        ]
        return JsonResponse({
            "status": "success",
            "total_count": total_count,
            "campaigns": campaigns,
        })

    except Exception as e:
        logger.error(f"Error listing campaigns: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to list campaigns: {str(e)}",
        }, status=500)


def get_campaign_status(request: HttpRequest):
    """
    GET /api/iot-fuzzer/testing/campaign/status/
    Get current campaign status and progress
    """
    if request.method != 'GET':
        return method_not_allowed("GET")

    try:
        campaign_id = request.GET.get('campaign_id')

        if not campaign_id:
            return JsonResponse({
                "status": "error",
                "message": "Campaign ID is required"
            }, status=400)

        fuzzer_manager = IoTFuzzerManager.get_instance()
        status = fuzzer_manager.get_campaign_status(campaign_id)

        return JsonResponse({
            "status": "success",
            "campaign_status": status
        })

    except Exception as e:
        logger.error(f"Error getting campaign status: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to get campaign status: {str(e)}"
        }, status=500)

def get_campaign_statistics(request: HttpRequest):
    """
    GET /api/iot-fuzzer/testing/statistics/
    Return AFL++-aligned runtime statistics (fixed key set)
    """
    if request.method != 'GET':
        return method_not_allowed("GET")

    try:
        campaign_id = request.GET.get('campaign_id')

        if not campaign_id:
            return JsonResponse({
                "status": "error",
                "message": "Campaign ID is required"
            }, status=400)

        fuzzer_manager = IoTFuzzerManager.get_instance()

        state = fuzzer_manager.get_campaign_state(campaign_id) or {}

        # Core AFL++ fields with strict defaults (no fallback chains)
        stats = {
            'execs_done': int(state.get('execs_done', 0)),
            'execs_per_sec': float(state.get('execs_per_sec', 0.0)),
            'execs_ps_last_min': float(state.get('execs_ps_last_min', 0.0)),
            'cycles_done': int(state.get('cycles_done', 0)),
            'cycles_wo_finds': int(state.get('cycles_wo_finds', 0)),
            'time_wo_finds': int(state.get('time_wo_finds', 0)),
            'corpus_count': int(state.get('corpus_count', 0)),
            'corpus_favored': int(state.get('corpus_favored', 0)),
            'corpus_found': int(state.get('corpus_found', 0)),
            'pending_total': int(state.get('pending_total', 0)),
            'pending_favs': int(state.get('pending_favs', 0)),
            'bitmap_cvg': float(state.get('bitmap_cvg', 0.0)),
            'stability': float(state.get('stability', 0.0)),
            'saved_crashes': int(state.get('saved_crashes', 0)),
            'saved_hangs': int(state.get('saved_hangs', 0)),
            'total_tmout': int(state.get('total_tmout', 0)),
            'run_time': int(state.get('run_time', 0)),
            'fuzz_time': int(state.get('fuzz_time', 0)),
            'last_update': int(state.get('last_update', 0)),
        }

        # Warn once if keys are missing in state
        missing = [k for k in stats.keys() if k not in state]
        if missing:
            logger.warning(f"[HTTP.get_statistics] Missing keys in campaign state: {missing}")

        return JsonResponse({
            "status": "success",
            "statistics": stats
        })

    except Exception as e:
        logger.error(f"Error getting campaign statistics: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to get campaign statistics: {str(e)}"
        }, status=500)

def get_test_groups(request: HttpRequest):
    """
    GET /api/iot-fuzzer/testing/test-groups/
    Get test groups with enhanced information for group selection
    """
    if request.method != 'GET':
        return method_not_allowed("GET")

    try:
        campaign_id = request.GET.get('campaign_id')

        # Get test groups from database with enhanced information
        from iotsploit_django.adapters.django.iot_fuzzer.models import TestGroup
        from django.db.models import Count, Q

        # Query test groups with test case counts and strategy information
        test_groups = TestGroup.objects.filter(enabled=True).annotate(
            test_cases_count=Count('test_cases', filter=Q(test_cases__enabled=True))
        ).order_by('name')

        groups_data = []
        for group in test_groups:
            # Calculate strategy distribution for this group
            strategy_stats = _calculate_group_strategy_distribution(group)

            groups_data.append({
                'id': group.id,
                'name': group.name,
                'description': group.description,
                'priority': group.priority,
                'protocol_type': group.protocol_type,
                'total_cases': group.total_cases,
                'completed_cases': group.completed_cases,
                'enabled_test_cases': group.test_cases_count,
                'strategy_distribution': strategy_stats,
                'has_bit_level_rules': strategy_stats.get('bit_level', 0) > 0,
                'has_field_level_rules': strategy_stats.get('field_level', 0) > 0,
                'campaign_id': campaign_id
            })

        return JsonResponse({
            "status": "success",
            "test_groups": groups_data,
            "total_groups": len(groups_data)
        })

    except Exception as e:
        logger.error(f"Error getting test groups: {str(e)}")
        return JsonResponse({
            "status": "error",
            "message": f"Failed to get test groups: {str(e)}"
        }, status=500)

def _calculate_group_strategy_distribution(group):
    """Calculate strategy distribution for a test group"""
    try:
        from iotsploit_django.adapters.django.iot_fuzzer.models import FuzzingRule

        # Get fuzzing rules for this group's test cases
        rules = FuzzingRule.objects.filter(
            test_case__group=group,
            test_case__enabled=True,
            enabled=True
        )

        strategy_counts = {
            'bit_level': 0,
            'field_level': 0,
            'total_rules': rules.count()
        }

        for rule in rules:
            if rule.target_type == 'bit':
                strategy_counts['bit_level'] += 1
            elif rule.target_type == 'field':
                strategy_counts['field_level'] += 1

        return strategy_counts

    except Exception as e:
        logger.error(f"Error calculating strategy distribution for group {group.id}: {e}")
        return {'bit_level': 0, 'field_level': 0, 'total_rules': 0}
