# coding=utf-8
"""敏感运行时凭证脱敏：防止 jt_mcp_session 写入聊天详情/工作流快照/日志。"""

import copy

SENSITIVE_VARIABLE_KEYS = {"jt_mcp_session"}


def mask_sensitive_value(value):
    if value is None or value == "":
        return value
    return "******"


def sanitize_workflow_snapshot(workflow_context, details):
    """返回脱敏副本（不修改内存中的真实工作流上下文，运行期仍需真实凭证调 MCP）。"""
    ctx = copy.deepcopy(workflow_context) if isinstance(workflow_context, dict) else workflow_context
    if isinstance(ctx, dict) and isinstance(ctx.get("global"), dict):
        for key in SENSITIVE_VARIABLE_KEYS:
            if key in ctx["global"]:
                ctx["global"][key] = mask_sensitive_value(ctx["global"][key])
    items = copy.deepcopy(details) if isinstance(details, list) else details
    if isinstance(items, list):
        for node_detail in items:
            if not isinstance(node_detail, dict):
                continue
            for field in node_detail.get("global_fields") or []:
                if isinstance(field, dict) and field.get("key") in SENSITIVE_VARIABLE_KEYS:
                    field["value"] = mask_sensitive_value(field.get("value"))
    return ctx, items
