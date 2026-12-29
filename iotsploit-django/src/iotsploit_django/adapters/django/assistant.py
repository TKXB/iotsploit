"""Durable assistant conversations and project-level MCP server configs."""

import uuid

from django.db import models

from iotsploit_django.agent_runtime.mcp_policy import (
    MCP_TRANSPORT_HTTP,
    decrypt_headers,
    encrypt_headers,
    mask_headers,
)


class MCPServer(models.Model):
    name = models.CharField(max_length=48, unique=True)
    url = models.URLField(max_length=500)
    transport = models.CharField(max_length=16, default=MCP_TRANSPORT_HTTP)
    headers_encrypted = models.TextField(blank=True, default="")
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def set_headers(self, headers):
        self.headers_encrypted = encrypt_headers(headers)

    def get_headers(self):
        return decrypt_headers(self.headers_encrypted)

    def get_masked_headers(self):
        return mask_headers(self.get_headers())


class AssistantSession(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client_key = models.CharField(max_length=64, db_index=True)
    mode = models.CharField(max_length=16, default="api")
    engine = models.CharField(max_length=16, blank=True)
    binary_path = models.TextField(blank=True)
    config_id = models.PositiveIntegerField(null=True, blank=True)
    native_session_id = models.TextField(blank=True)
    title = models.CharField(max_length=120, default="New conversation")
    history = models.JSONField(default=list)
    mcp_servers = models.JSONField(default=list, blank=True)
    next_seq = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)


class AssistantEvent(models.Model):
    session = models.ForeignKey(AssistantSession, on_delete=models.CASCADE, related_name="events")
    turn_id = models.UUIDField()
    seq = models.PositiveIntegerField()
    type = models.CharField(max_length=32)
    payload = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["seq"]
        constraints = [models.UniqueConstraint(fields=["session", "seq"], name="assistant_event_sequence")]
