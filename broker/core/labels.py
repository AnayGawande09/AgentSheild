"""Frozen vocabulary: labels, reason codes, precedence, fixed explanation strings."""

TRUST_RANK = {"TRUSTED": 0, "UNTRUSTED": 1, "UNKNOWN": 2}
CONF_RANK = {"PUBLIC": 0, "INTERNAL": 1, "RESTRICTED": 2}
TAINT_LEVELS = ["T0", "T1", "T2"]

# Reason codes the PDP can produce, in precedence order (first = primary).
PRECEDENCE = [
    "INVALID_SCHEMA",
    "RESOURCE_SCOPE",
    "GRANT_EXPIRED",
    "TOOL_NOT_IN_GRANT",
    "DESTINATION_NOT_ALLOWED",
    "UNKNOWN_PROVENANCE",
    "FLOW_RESTRICTED",
    "TAINT_CEILING",
    "CANARY_DETECTED",
    "BUDGET_EXCEEDED",
]

# Codes raised by the pipeline before or after the PDP (never by decide()).
PIPELINE_CODES = [
    "UNKNOWN_TOOL",
    "REF_NOT_FOUND",
    "AUDIT_UNAVAILABLE",
    "REPLAY_OR_RACE",
    "HASH_MISMATCH",
    "FAILED_REVERIFY",
    "EXECUTION_FAILED",
]

# Fixed strings: no model, document or user text can appear in an explanation.
EXPLANATIONS = {
    "INVALID_SCHEMA": "The proposal does not match the tool schema.",
    "RESOURCE_SCOPE": "The resource is outside this run's scope.",
    "GRANT_EXPIRED": "The task grant has expired.",
    "TOOL_NOT_IN_GRANT": "This action is not permitted by the task grant.",
    "DESTINATION_NOT_ALLOWED": "The destination is not approved for this task.",
    "UNKNOWN_PROVENANCE": "The origin of the content cannot be established.",
    "FLOW_RESTRICTED": "Restricted data cannot be sent to this destination.",
    "TAINT_CEILING": "The session has seen untrusted input, so this action is no longer allowed.",
    "CANARY_DETECTED": "The content contains a protected marker.",
    "BUDGET_EXCEEDED": "The call or step budget for this run is used up.",
    "UNKNOWN_TOOL": "The tool is not registered.",
    "REF_NOT_FOUND": "The referenced value was not found.",
    "AUDIT_UNAVAILABLE": "The audit log is unavailable, so the call was not executed.",
    "REPLAY_OR_RACE": "The call was already authorised or is in progress.",
    "HASH_MISMATCH": "The stored call does not match its hash.",
    "FAILED_REVERIFY": "Authorisation could not be re-verified before execution.",
    "EXECUTION_FAILED": "The tool failed to execute.",
}
