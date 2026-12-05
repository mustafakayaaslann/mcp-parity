"""MCP 2026-07-28 protocol Pydantic v2 schemas (stateless discovery, caching, and MRTR)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

MCP_PROTOCOL_VERSION = "2026-07-28"
CacheScope = Literal["public", "private"]


class ToolAnnotations(BaseModel):
    model_config = ConfigDict(extra="allow")

    title: str | None = None
    readOnlyHint: bool | None = None
    destructiveHint: bool | None = None
    idempotentHint: bool | None = None
    openWorldHint: bool | None = None


class ToolDefinition(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = Field(min_length=1)
    title: str | None = None
    description: str | None = None
    inputSchema: dict[str, Any] = Field(default_factory=dict)
    outputSchema: dict[str, Any] | None = None
    annotations: ToolAnnotations | None = None


class ToolsListResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    tools: list[ToolDefinition] = Field(default_factory=list)
    nextCursor: str | None = None
    ttlMs: int | None = Field(default=None, ge=0)
    cacheScope: CacheScope | None = None


class ResourceDefinition(BaseModel):
    model_config = ConfigDict(extra="allow")

    uri: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str | None = None
    mimeType: str | None = None


class ResourcesListResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    resources: list[ResourceDefinition] = Field(default_factory=list)
    nextCursor: str | None = None
    ttlMs: int | None = Field(default=None, ge=0)
    cacheScope: CacheScope | None = None


class PromptDefinition(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = Field(min_length=1)
    description: str | None = None
    arguments: list[dict[str, Any]] = Field(default_factory=list)


class PromptsListResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    prompts: list[PromptDefinition] = Field(default_factory=list)
    nextCursor: str | None = None
    ttlMs: int | None = Field(default=None, ge=0)
    cacheScope: CacheScope | None = None


class ServerDiscoverResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    protocolVersion: str
    serverInfo: dict[str, Any]
    capabilities: dict[str, Any] = Field(default_factory=dict)
    instructions: str | None = None
    ttlMs: int | None = Field(default=None, ge=0)
    cacheScope: CacheScope | None = None


class InitializeParams(BaseModel):
    """Backward-compatibility handshake request model for stdio MCP servers."""

    model_config = ConfigDict(extra="allow")

    protocolVersion: str
    capabilities: dict[str, Any] = Field(default_factory=dict)
    clientInfo: dict[str, Any] = Field(default_factory=dict)


class InitializeResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    protocolVersion: str
    capabilities: dict[str, Any] = Field(default_factory=dict)
    serverInfo: dict[str, Any] = Field(default_factory=dict)
    instructions: str | None = None


class SamplingCreateMessageParams(BaseModel):
    """MRTR / server-initiated sampling/createMessage model."""

    model_config = ConfigDict(extra="allow")

    messages: list[dict[str, Any]] = Field(default_factory=list)
    systemPrompt: str | None = None
    includeContext: Literal["none", "thisServer", "allServers"] | str | None = None
    maxTokens: int = Field(default=1024, ge=1)


class ElicitationCreateParams(BaseModel):
    """MRTR / server-initiated elicitation/create model."""

    model_config = ConfigDict(extra="allow")

    mode: Literal["form", "url"] | str = "form"
    message: str
    requestedSchema: dict[str, Any] | None = None
    url: str | None = None


class MrtrInputRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str | None = None
    kind: Literal["elicitation", "sampling", "confirmation"] | str = "elicitation"
    message: str | None = None
    requestedSchema: dict[str, Any] | None = None
    systemPrompt: str | None = None
    messages: list[dict[str, Any]] | None = None
    url: str | None = None


class MrtrInputRequiredResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    resultType: Literal["input_required"]
    inputRequests: dict[str, MrtrInputRequest | dict[str, Any]] | list[MrtrInputRequest] = Field(
        default_factory=dict
    )
    requestState: str = Field(min_length=1)


class ToolsCallParams(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    requestState: str | None = None
    inputResponses: dict[str, Any] | list[dict[str, Any]] | None = None


class ToolsCallResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    resultType: Literal["complete", "partial", "input_required"] | None = None
    content: list[dict[str, Any]] = Field(default_factory=list)
    structuredContent: dict[str, Any] | None = None
    isError: bool = False
    inputRequests: dict[str, MrtrInputRequest | dict[str, Any]] | list[MrtrInputRequest] | None = None
    requestState: str | None = None


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "CacheScope",
    "ElicitationCreateParams",
    "InitializeParams",
    "InitializeResult",
    "MrtrInputRequest",
    "MrtrInputRequiredResult",
    "PromptDefinition",
    "PromptsListResult",
    "ResourceDefinition",
    "ResourcesListResult",
    "SamplingCreateMessageParams",
    "ServerDiscoverResult",
    "ToolAnnotations",
    "ToolDefinition",
    "ToolsCallParams",
    "ToolsCallResult",
    "ToolsListResult",
]
