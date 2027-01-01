from django.urls import path

from iotsploit_django.view_handlers.ai_model_views import (
    ai_fetch_models,
    ai_model_create,
    ai_model_delete,
    ai_model_detail,
    ai_model_list,
    ai_model_set_default,
    ai_model_test_connection,
    ai_model_update,
    ai_provider_list,
)
from iotsploit_django.view_handlers.assistant_proxy_views import (
    assistant_proxy_config,
    assistant_proxy_test,
)
from iotsploit_django.view_handlers.mcp_server_views import (
    mcp_server_builtin_test,
    mcp_server_create,
    mcp_server_delete,
    mcp_server_list,
    mcp_server_test,
    mcp_server_update,
)


urlpatterns = [
    path("ai-models/", ai_model_list, name="ai_model_list"),
    path("ai-models/create/", ai_model_create, name="ai_model_create"),
    path("ai-models/<int:pk>/", ai_model_detail, name="ai_model_detail"),
    path("ai-models/<int:pk>/update/", ai_model_update, name="ai_model_update"),
    path("ai-models/<int:pk>/delete/", ai_model_delete, name="ai_model_delete"),
    path("ai-models/<int:pk>/test/", ai_model_test_connection, name="ai_model_test_connection"),
    path("ai-models/<int:pk>/set-default/", ai_model_set_default, name="ai_model_set_default"),
    path("ai-models/providers/", ai_provider_list, name="ai_provider_list"),
    path("ai-models/fetch-models/", ai_fetch_models, name="ai_fetch_models"),
    path("mcp-servers/", mcp_server_list, name="mcp_server_list"),
    path("mcp-servers/create/", mcp_server_create, name="mcp_server_create"),
    path("mcp-servers/builtin/test/", mcp_server_builtin_test, name="mcp_server_builtin_test"),
    path("mcp-servers/<int:pk>/update/", mcp_server_update, name="mcp_server_update"),
    path("mcp-servers/<int:pk>/delete/", mcp_server_delete, name="mcp_server_delete"),
    path("mcp-servers/<int:pk>/test/", mcp_server_test, name="mcp_server_test"),
    path("assistant-proxy/", assistant_proxy_config, name="assistant_proxy_config"),
    path("assistant-proxy/test/", assistant_proxy_test, name="assistant_proxy_test"),
]
