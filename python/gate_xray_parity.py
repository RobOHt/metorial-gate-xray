"""Independent Python 3 parity implementation of all Metorial Gate X-Ray
simulation engines and the 60-case verification suite.

Produces the exact byte-for-byte canonical vector and SHA-256 parity digest
as `src/engine/evalSuite.ts`.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import unquote, urljoin, urlsplit

SAFE_PARAM_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
VALID_OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SAFE_TENANT_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
SHELL_META_RE = re.compile(r"[&|;`$<>()\"\r\n\t\\]")
CRLF_RE = re.compile(r"\r\n|\r")

VALID_DIGEST_A = (
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)
VALID_DIGEST_B = (
    "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

CanonicalScalar = str | int | bool
CanonicalMap = dict[str, CanonicalScalar]


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def format_scalar(value: CanonicalScalar) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def serialize_canonical_map(mapping: CanonicalMap) -> str:
    return ",".join(f"{key}={format_scalar(mapping[key])}" for key in sorted(mapping.keys()))


# ---------------------------------------------------------------------------
# Outpost (metorial/outpost@a664c95)
# ---------------------------------------------------------------------------


def _extract_query_connection_token(path: str, explicit: str | None = None) -> str | None:
    if explicit and explicit.strip():
        return explicit.strip()
    if "?" not in path:
        return None
    query = path.split("?", 1)[1]
    for part in query.split("&"):
        if "=" in part:
            key, val = part.split("=", 1)
            if key == "connection_token" and val.strip():
                return val.strip()
    return None


def _is_mcp_connect_path(raw_path: str) -> bool:
    clean = raw_path.split("?", 1)[0]
    return clean == "/connect/mcp" or clean.startswith("/connect/mcp/")


def simulate_classify_request(
    *,
    method: str,
    path: str,
    raw_body: str,
    mode: str,
    authorization: str | None = None,
    connection_token_query: str | None = None,
    accept: str | None = None,
    content_encoding: str | None = None,
) -> dict[str, Any]:
    method_u = method.upper()
    vulns: list[str] = []

    if not _is_mcp_connect_path(path):
        return {
            "classification": "passthrough",
            "middlewareExecuted": False,
            "piiRedacted": False,
            "blockedStatus": None,
            "upstreamReached": True,
            "vulnerabilitiesTriggered": vulns,
        }

    has_auth = bool(authorization and authorization.strip())
    has_query_token = bool(_extract_query_connection_token(path, connection_token_query))

    if mode == "head":
        if not has_auth:
            vulns.append(
                "query-token-auth-bypass" if has_query_token else "unauth-mcp-fail-open"
            )
            return {
                "classification": "passthrough",
                "middlewareExecuted": False,
                "piiRedacted": False,
                "blockedStatus": None,
                "upstreamReached": True,
                "vulnerabilitiesTriggered": vulns,
            }

        if method_u == "GET":
            accepts_sse = "text/event-stream" in (accept or "").lower()
            if not accepts_sse:
                vulns.append("non-sse-get-misclassified")
            return {
                "classification": "mcp_get",
                "middlewareExecuted": True,
                "piiRedacted": accepts_sse,
                "blockedStatus": None,
                "upstreamReached": True,
                "vulnerabilitiesTriggered": vulns,
            }

        if method_u == "POST":
            enc = (content_encoding or "").strip().lower()
            if enc and enc != "identity":
                vulns.append("compressed-body-fail-open")
                return {
                    "classification": "passthrough",
                    "middlewareExecuted": False,
                    "piiRedacted": False,
                    "blockedStatus": None,
                    "upstreamReached": True,
                    "vulnerabilitiesTriggered": vulns,
                }
            try:
                parsed = json.loads(raw_body)
            except Exception:
                vulns.append("malformed-json-fail-open")
                return {
                    "classification": "passthrough",
                    "middlewareExecuted": False,
                    "piiRedacted": False,
                    "blockedStatus": None,
                    "upstreamReached": True,
                    "vulnerabilitiesTriggered": vulns,
                }
            if isinstance(parsed, list):
                vulns.append("batch-array-fail-open")
                return {
                    "classification": "passthrough",
                    "middlewareExecuted": False,
                    "piiRedacted": False,
                    "blockedStatus": None,
                    "upstreamReached": True,
                    "vulnerabilitiesTriggered": vulns,
                }
            if isinstance(parsed, dict) and parsed.get("jsonrpc") == "2.0":
                return {
                    "classification": "mcp_post",
                    "middlewareExecuted": True,
                    "piiRedacted": True,
                    "blockedStatus": None,
                    "upstreamReached": True,
                    "vulnerabilitiesTriggered": vulns,
                }
            vulns.append("non-jsonrpc-fail-open")
            return {
                "classification": "passthrough",
                "middlewareExecuted": False,
                "piiRedacted": False,
                "blockedStatus": None,
                "upstreamReached": True,
                "vulnerabilitiesTriggered": vulns,
            }

        return {
            "classification": "passthrough",
            "middlewareExecuted": False,
            "piiRedacted": False,
            "blockedStatus": None,
            "upstreamReached": True,
            "vulnerabilitiesTriggered": vulns,
        }

    # Patched
    if not has_auth and not has_query_token:
        return {
            "classification": "rejected",
            "middlewareExecuted": False,
            "piiRedacted": False,
            "blockedStatus": 401,
            "upstreamReached": False,
            "vulnerabilitiesTriggered": vulns,
        }

    if method_u == "GET":
        accepts_sse = "text/event-stream" in (accept or "").lower()
        if not accepts_sse:
            return {
                "classification": "rejected",
                "middlewareExecuted": False,
                "piiRedacted": False,
                "blockedStatus": 406,
                "upstreamReached": False,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "classification": "mcp_get",
            "middlewareExecuted": True,
            "piiRedacted": True,
            "blockedStatus": None,
            "upstreamReached": True,
            "vulnerabilitiesTriggered": vulns,
        }

    if method_u == "POST":
        enc = (content_encoding or "").strip().lower()
        if enc and enc != "identity":
            return {
                "classification": "rejected",
                "middlewareExecuted": False,
                "piiRedacted": False,
                "blockedStatus": 415,
                "upstreamReached": False,
                "vulnerabilitiesTriggered": vulns,
            }
        try:
            parsed = json.loads(raw_body)
        except Exception:
            return {
                "classification": "rejected",
                "middlewareExecuted": False,
                "piiRedacted": False,
                "blockedStatus": 400,
                "upstreamReached": False,
                "vulnerabilitiesTriggered": vulns,
            }
        if isinstance(parsed, list):
            return {
                "classification": "rejected",
                "middlewareExecuted": False,
                "piiRedacted": False,
                "blockedStatus": 400,
                "upstreamReached": False,
                "vulnerabilitiesTriggered": vulns,
            }
        if isinstance(parsed, dict) and parsed.get("jsonrpc") == "2.0":
            return {
                "classification": "mcp_post",
                "middlewareExecuted": True,
                "piiRedacted": True,
                "blockedStatus": None,
                "upstreamReached": True,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "classification": "rejected",
            "middlewareExecuted": False,
            "piiRedacted": False,
            "blockedStatus": 400,
            "upstreamReached": False,
            "vulnerabilitiesTriggered": vulns,
        }

    if method_u == "DELETE":
        return {
            "classification": "passthrough",
            "middlewareExecuted": True,
            "piiRedacted": True,
            "blockedStatus": None,
            "upstreamReached": True,
            "vulnerabilitiesTriggered": vulns,
        }

    return {
        "classification": "rejected",
        "middlewareExecuted": False,
        "piiRedacted": False,
        "blockedStatus": 405,
        "upstreamReached": False,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_sse_chunks(chunks: list[str], mode: str) -> dict[str, Any]:
    ground_truth = CRLF_RE.sub("\n", "".join(chunks))
    normalized = ""

    if mode == "head":
        for chunk in chunks:
            normalized += CRLF_RE.sub("\n", chunk)
    else:
        pending_cr = False
        for raw_chunk in chunks:
            if len(raw_chunk) == 0:
                continue
            chunk = raw_chunk
            if pending_cr:
                if chunk.startswith("\n"):
                    chunk = chunk[1:]
                normalized += "\n"
                pending_cr = False
            if chunk.endswith("\r"):
                pending_cr = True
                chunk = chunk[:-1]
            normalized += CRLF_RE.sub("\n", chunk)
        if pending_cr:
            normalized += "\n"

    spurious_split = normalized != ground_truth
    raw_blocks = [b for b in normalized.split("\n\n") if b]
    frames = []
    for idx, block in enumerate(raw_blocks):
        event = None
        frame_id = None
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("id:"):
                frame_id = line[3:].strip()
            elif line.startswith("data:"):
                after = line[5:]
                data_lines.append(after[1:] if after.startswith(" ") else after)
        data = "\n".join(data_lines) if data_lines else None
        json_valid = False
        if data is not None:
            try:
                json.loads(data)
                json_valid = True
            except Exception:
                json_valid = False
        unparsed = data is None or not json_valid
        frames.append(
            {
                "index": idx,
                "event": event,
                "id": frame_id,
                "data": data,
                "jsonValid": json_valid,
                "unparsedRawPassthrough": unparsed,
            }
        )

    unparsed_count = sum(1 for f in frames if f["unparsedRawPassthrough"])
    return {
        "frames": frames,
        "spuriousSplitDetected": spurious_split,
        "unparsedRawPassthroughCount": unparsed_count,
    }


def simulate_post_sse_exchange(
    *,
    client_request_id: int | str,
    upstream_content_type: str,
    upstream_http_status: int,
    events: list[dict[str, Any]],
    mode: str,
) -> dict[str, Any]:
    vulns: list[str] = []
    lower_media = upstream_content_type.split(";", 1)[0].strip().lower()

    if mode == "head":
        if "text/event-stream" in upstream_content_type:
            media = "sse"
        elif "application/json" in upstream_content_type:
            media = "json"
        else:
            media = "unrecognized"
            if lower_media in ("text/event-stream", "application/json"):
                vulns.append("case-sensitive-content-type-bypass")
    else:
        if lower_media == "text/event-stream":
            media = "sse"
        elif lower_media == "application/json":
            media = "json"
        else:
            media = "unrecognized"

    if media == "unrecognized":
        return {
            "recognizedMediaType": media,
            "clientHttpStatus": upstream_http_status,
            "wwwAuthenticatePreserved": True,
            "matchedEventIndex": None,
            "matchedFrameKind": "none",
            "intermediateMiddlewareExecutedCount": 0,
            "intermediateMiddlewareBypassedCount": 0,
            "vulnerabilitiesTriggered": vulns,
        }

    if media == "json":
        is_non_2xx = upstream_http_status < 200 or upstream_http_status >= 300
        if mode == "head" and is_non_2xx:
            vulns.append("non-2xx-rewritten-to-200")
            if upstream_http_status in (401, 403):
                vulns.append("www-authenticate-stripped")
            return {
                "recognizedMediaType": media,
                "clientHttpStatus": 200,
                "wwwAuthenticatePreserved": False,
                "matchedEventIndex": 0 if events else None,
                "matchedFrameKind": "reply" if events else "none",
                "intermediateMiddlewareExecutedCount": 0,
                "intermediateMiddlewareBypassedCount": 0,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "recognizedMediaType": media,
            "clientHttpStatus": upstream_http_status,
            "wwwAuthenticatePreserved": True,
            "matchedEventIndex": 0 if events else None,
            "matchedFrameKind": "reply" if events else "none",
            "intermediateMiddlewareExecutedCount": 0,
            "intermediateMiddlewareBypassedCount": 0,
            "vulnerabilitiesTriggered": vulns,
        }

    matched_idx: int | None = None
    matched_kind = "none"
    exec_count = 0
    bypass_count = 0

    for idx, ev in enumerate(events):
        has_id = "id" in ev and ev["id"] is not None
        has_method = "method" in ev and ev["method"] is not None
        has_reply_payload = ("result" in ev and ev["result"] is not None) or (
            "error" in ev and ev["error"] is not None
        )
        is_server_req = has_id and has_method
        is_reply = has_id and (not has_method) and has_reply_payload
        id_matches = has_id and type(ev["id"]) is type(client_request_id) and ev["id"] == client_request_id

        if mode == "head":
            if id_matches:
                matched_idx = idx
                if is_server_req:
                    matched_kind = "server_request_hijack"
                    vulns.append("server-request-id-hijack")
                else:
                    matched_kind = "reply"
                break
            else:
                bypass_count += 1
        else:
            if id_matches and is_reply:
                matched_idx = idx
                matched_kind = "reply"
                break
            else:
                exec_count += 1

    if mode == "head" and bypass_count > 0:
        vulns.append("intermediate-sse-middleware-bypass")

    return {
        "recognizedMediaType": media,
        "clientHttpStatus": upstream_http_status,
        "wwwAuthenticatePreserved": True,
        "matchedEventIndex": matched_idx,
        "matchedFrameKind": matched_kind,
        "intermediateMiddlewareExecutedCount": exec_count,
        "intermediateMiddlewareBypassedCount": bypass_count,
        "vulnerabilitiesTriggered": vulns,
    }


def _url_origin(raw_url: str) -> str:
    parts = urlsplit(raw_url)
    return f"{parts.scheme}://{parts.netloc}"


def simulate_parent_adapter(
    *,
    route: str,
    param1: str,
    authenticated: bool,
    upstream_endpoint: str,
    base_path: str,
    mode: str,
    param2: str | None = None,
) -> dict[str, Any]:
    vulns: list[str] = []
    norm_base = "/" + base_path.lstrip("/").rstrip("/")
    upstream_origin = _url_origin(upstream_endpoint)
    p2_raw = param2 if param2 is not None else "default"

    def build_rel(p1: str, p2: str) -> str:
        if route == "manifest":
            return f"{p1}/manifest"
        if route == "public-key":
            return f"{p1}/public-key/{p2}"
        return f"{p1}/issuer-key/{p2}"

    if mode == "head":
        if not authenticated:
            vulns.append("unauthenticated-parent-adapter")
        decoded_p1 = unquote(param1)
        decoded_p2 = unquote(p2_raw)
        rel = build_rel(decoded_p1, decoded_p2)
        if decoded_p1.startswith(("http://", "https://", "//")):
            resolved = urljoin(upstream_endpoint, decoded_p1)
        else:
            joined = f"/{rel}" if norm_base == "/" else f"{norm_base}/{rel}"
            resolved = urljoin(upstream_endpoint, joined)
        resolved_parts = urlsplit(resolved)
        origin_changed = f"{resolved_parts.scheme}://{resolved_parts.netloc}" != upstream_origin
        within_base = (not origin_changed) and (
            norm_base == "/"
            or resolved_parts.path == norm_base
            or resolved_parts.path.startswith(f"{norm_base}/")
        )
        escaped = not within_base
        if origin_changed:
            vulns.append("parent-adapter-origin-ssrf")
        if escaped:
            vulns.append("parent-adapter-path-traversal")
        if (not authenticated) or escaped:
            vulns.append("forged-parent-ed25519-signature")
        return {
            "status": 200,
            "resolvedUrl": resolved,
            "traversalEscapedBasePath": escaped,
            "originChanged": origin_changed,
            "signedByParentKey": True,
            "vulnerabilitiesTriggered": vulns,
        }

    # Patched
    if not authenticated:
        return {
            "status": 401,
            "resolvedUrl": None,
            "traversalEscapedBasePath": False,
            "originChanged": False,
            "signedByParentKey": False,
            "vulnerabilitiesTriggered": vulns,
        }

    p1_valid = bool(SAFE_PARAM_RE.match(param1))
    p2_valid = route == "manifest" or bool(SAFE_PARAM_RE.match(p2_raw))
    if (not p1_valid) or (not p2_valid):
        return {
            "status": 400,
            "resolvedUrl": None,
            "traversalEscapedBasePath": False,
            "originChanged": False,
            "signedByParentKey": False,
            "vulnerabilitiesTriggered": vulns,
        }

    rel = build_rel(param1, p2_raw)
    joined = f"/{rel}" if norm_base == "/" else f"{norm_base}/{rel}"
    resolved = urljoin(upstream_endpoint, joined)
    resolved_parts = urlsplit(resolved)
    origin_matches = f"{resolved_parts.scheme}://{resolved_parts.netloc}" == upstream_origin
    prefix_matches = norm_base == "/" or resolved_parts.path.startswith(f"{norm_base}/")
    if not origin_matches or not prefix_matches:
        return {
            "status": 400,
            "resolvedUrl": None,
            "traversalEscapedBasePath": False,
            "originChanged": False,
            "signedByParentKey": False,
            "vulnerabilitiesTriggered": vulns,
        }

    return {
        "status": 200,
        "resolvedUrl": resolved,
        "traversalEscapedBasePath": False,
        "originChanged": False,
        "signedByParentKey": True,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_request_auth_and_cors(
    *,
    requested_service: str,
    granted_services: list[str],
    signed_host: str,
    actual_host: str,
    child_access_empty: bool,
    mode: str,
    forwarded_host: str | None = None,
    cors_origin: str | None = None,
    cors_allowlist: list[str] | None = None,
) -> dict[str, Any]:
    vulns: list[str] = []
    signed_l = signed_host.strip().lower()
    actual_l = actual_host.strip().lower()
    fwd_l = forwarded_host.strip().lower() if forwarded_host else None

    host_spoof_accepted = False
    if mode == "head":
        eff_host = fwd_l if fwd_l else actual_l
        host_verified = signed_l == eff_host
        if host_verified and signed_l != actual_l:
            host_spoof_accepted = True
            vulns.append("x-forwarded-host-spoofing")
    else:
        host_verified = signed_l == actual_l

    if mode == "head":
        if child_access_empty:
            service_auth = True
            vulns.append("empty-child-access-wildcard")
        elif requested_service in granted_services:
            service_auth = True
        elif any(g and requested_service.startswith(g) for g in granted_services):
            service_auth = True
            vulns.append("service-prefix-confusion")
        else:
            service_auth = False
    else:
        if child_access_empty:
            service_auth = False
        else:
            service_auth = requested_service in granted_services

    access_granted = host_verified and service_auth
    http_status = 401 if not host_verified else (403 if not service_auth else 200)

    cors_allowed: str | None = None
    cors_creds = False
    vary_origin = False

    if cors_origin and cors_origin.strip():
        origin = cors_origin.strip()
        allowlist = cors_allowlist or []
        if mode == "head":
            if len(allowlist) == 0 or "*" in allowlist:
                cors_allowed = origin
                cors_creds = True
                vary_origin = False
                vulns.append("cors-wildcard-credentials-reflection")
                vulns.append("cors-missing-vary-origin")
            elif origin in allowlist:
                cors_allowed = origin
                cors_creds = True
                vary_origin = False
                vulns.append("cors-missing-vary-origin")
            elif any(origin.startswith(a) for a in allowlist):
                cors_allowed = origin
                cors_creds = True
                vary_origin = False
                vulns.append("cors-origin-prefix-bypass")
                vulns.append("cors-missing-vary-origin")
        else:
            exact = any(a != "*" and a == origin for a in allowlist)
            if exact:
                cors_allowed = origin
                cors_creds = True
                vary_origin = True
            elif "*" in allowlist:
                cors_allowed = "*"
                cors_creds = False
                vary_origin = False
            else:
                cors_allowed = None
                cors_creds = False
                vary_origin = True

    return {
        "accessGranted": access_granted,
        "httpStatus": http_status,
        "hostVerified": host_verified,
        "hostSpoofAccepted": host_spoof_accepted,
        "corsAllowedOrigin": cors_allowed,
        "corsAllowCredentials": cors_creds,
        "varyOriginSet": vary_origin,
        "vulnerabilitiesTriggered": vulns,
    }


# ---------------------------------------------------------------------------
# Cosmos (metorial/cosmos@251381f)
# ---------------------------------------------------------------------------


def simulate_mtls_stream(
    *,
    tls_enabled: bool,
    has_client_cert: bool,
    claimed_hostname: str,
    target_node: str,
    env_secrets: dict[str, str],
    mode: str,
    cert_common_name: str | None = None,
) -> dict[str, Any]:
    vulns: list[str] = []
    sorted_keys = sorted(env_secrets.keys())

    if mode == "head":
        if not tls_enabled:
            vulns.append("plaintext-agent-stream-allowed")
        if not has_client_cert:
            vulns.append("mtls-client-auth-disabled")
        is_impersonation = (
            (not has_client_cert)
            or (not cert_common_name)
            or cert_common_name != claimed_hostname
        )
        if is_impersonation:
            vulns.append("hostname-fallback-impersonation")
        slot_overwritten = claimed_hostname == target_node
        hijacked = slot_overwritten and is_impersonation
        leaked = sorted_keys if hijacked else []
        if hijacked:
            vulns.append("node-stream-hijack-secret-exfil")
        return {
            "clientAuthPolicy": "NoClientCert",
            "handshakeAccepted": True,
            "authenticatedIdentity": claimed_hostname,
            "streamSlotOverwritten": slot_overwritten,
            "streamHijacked": hijacked,
            "leakedSecretKeys": leaked,
            "vulnerabilitiesTriggered": vulns,
        }

    if not tls_enabled:
        return {
            "clientAuthPolicy": "RequireAndVerifyClientCert",
            "handshakeAccepted": False,
            "authenticatedIdentity": None,
            "streamSlotOverwritten": False,
            "streamHijacked": False,
            "leakedSecretKeys": [],
            "vulnerabilitiesTriggered": vulns,
        }
    if (not has_client_cert) or (not cert_common_name) or (not cert_common_name.strip()):
        return {
            "clientAuthPolicy": "RequireAndVerifyClientCert",
            "handshakeAccepted": False,
            "authenticatedIdentity": None,
            "streamSlotOverwritten": False,
            "streamHijacked": False,
            "leakedSecretKeys": [],
            "vulnerabilitiesTriggered": vulns,
        }
    cn = cert_common_name.strip()
    if cn != claimed_hostname:
        return {
            "clientAuthPolicy": "RequireAndVerifyClientCert",
            "handshakeAccepted": True,
            "authenticatedIdentity": cn,
            "streamSlotOverwritten": False,
            "streamHijacked": False,
            "leakedSecretKeys": [],
            "vulnerabilitiesTriggered": vulns,
        }
    return {
        "clientAuthPolicy": "RequireAndVerifyClientCert",
        "handshakeAccepted": True,
        "authenticatedIdentity": cn,
        "streamSlotOverwritten": cn == target_node,
        "streamHijacked": False,
        "leakedSecretKeys": [],
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_vault_pki_timeline(
    *,
    cert_ttl_hours: int,
    renew_before_hours: int,
    tick_interval_hours: int,
    max_hours: int,
    mode: str,
    malformed_vault_response: bool = False,
) -> dict[str, Any]:
    vulns: list[str] = []
    ttl = max(1, int(cert_ttl_hours))
    renew_before = max(0, int(renew_before_hours))
    tick = max(1, int(tick_interval_hours))
    max_h = max(0, int(max_hours))

    disk_exp = ttl
    mem_exp = ttl
    renewals_on_disk = 0
    live_reloads = 0
    panic_triggered = False
    outage_hours = 0
    first_outage_hour: int | None = None
    crashed = False
    malformed_handled = False
    points = []

    for hour in range(0, max_h + 1):
        is_renewal = (
            (not crashed)
            and hour > 0
            and (hour % tick == 0)
            and (disk_exp - hour <= renew_before)
        )
        if is_renewal:
            if malformed_vault_response:
                if mode == "head":
                    panic_triggered = True
                    crashed = True
                    vulns.append("vault-unchecked-type-assertion-panic")
                else:
                    malformed_handled = True
            else:
                disk_exp = hour + ttl
                renewals_on_disk += 1
                if mode == "patched":
                    mem_exp = disk_exp
                    live_reloads += 1

        healthy = (not crashed) and (hour < mem_exp)
        if not healthy:
            outage_hours += 1
            if first_outage_hour is None:
                first_outage_hour = hour
                if (not crashed) and mode == "head" and disk_exp > hour:
                    vulns.append("stale-in-memory-cert-outage")
        points.append({"hour": hour, "handshakeHealthy": healthy})

    if malformed_vault_response and (not panic_triggered) and (not malformed_handled):
        if mode == "head":
            panic_triggered = True
            vulns.append("vault-unchecked-type-assertion-panic")
            outage_hours = len(points)
            first_outage_hour = 0

    return {
        "outageHours": outage_hours,
        "firstOutageHour": first_outage_hour,
        "panicTriggered": panic_triggered,
        "renewalsOnDisk": renewals_on_disk,
        "liveReloads": live_reloads,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_grpc_stream_chaos(
    *,
    concurrent_deployments: int,
    reconnect_overlap: bool,
    heartbeat_interval_sec: int,
    mode: str,
) -> dict[str, Any]:
    vulns: list[str] = []
    deps = max(0, int(concurrent_deployments))
    hb = max(1, int(heartbeat_interval_sec))

    unlocked_race = False
    concurrent_send = False
    evicted = False
    downtime = 0

    if mode == "head":
        if reconnect_overlap or deps > 0:
            unlocked_race = True
            vulns.append("unlocked-len-map-race")
        if deps > 1:
            concurrent_send = True
            vulns.append("concurrent-grpc-stream-send")
        if reconnect_overlap:
            evicted = True
            downtime = hb
            vulns.append("reconnect-defer-evicts-live-stream")

    return {
        "unlockedLenMapRace": unlocked_race,
        "concurrentStreamSendViolation": concurrent_send,
        "reconnectEvictedLiveStream": evicted,
        "downtimeUntilHeartbeatSec": downtime,
        "vulnerabilitiesTriggered": vulns,
    }


# ---------------------------------------------------------------------------
# Signal (metorial/signal@b90112b)
# ---------------------------------------------------------------------------


def _parse_ipv4(host: str) -> tuple[int, int, int, int] | None:
    clean = host[7:] if host.startswith("::ffff:") else host
    parts = clean.split(".")
    if len(parts) != 4:
        return None
    nums: list[int] = []
    for p in parts:
        if not p.isdigit():
            return None
        n = int(p)
        if n < 0 or n > 255:
            return None
        nums.append(n)
    return (nums[0], nums[1], nums[2], nums[3])


def _classify_ip_or_host(host_or_ip: str) -> tuple[bool, bool, bool]:
    lower = host_or_ip.strip().lower().strip("[]")
    if (
        lower in ("localhost", "::1", "0:0:0:0:0:0:0:1", "metadata.google.internal")
        or lower.startswith(("fe80:", "fc", "fd"))
    ):
        return (False, True, False)
    ipv4 = _parse_ipv4(lower)
    if ipv4 is None:
        return (False, False, False)
    a, b, c, d = ipv4
    if (a, b, c, d) == (168, 63, 129, 16):
        return (True, False, False)
    if a == 100 and 64 <= b <= 127:
        return (False, False, True)
    std_priv = (
        a == 0
        or a == 10
        or a == 127
        or (a == 169 and b == 254)
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
    )
    return (False, std_priv, False)


def _evaluate_url_ssrf(raw_url: str, resolved_ip: str | None = None) -> dict[str, Any]:
    parts = urlsplit(raw_url)
    if not parts.scheme or not parts.netloc:
        return {
            "isUnsafe": True,
            "isAzureWireserver": False,
            "isStandardPrivate": False,
            "isNonHttpProtocol": True,
        }
    if parts.scheme not in ("http", "https"):
        return {
            "isUnsafe": True,
            "isAzureWireserver": False,
            "isStandardPrivate": False,
            "isNonHttpProtocol": True,
        }
    h_az, h_priv, h_cgnat = _classify_ip_or_host(parts.hostname or "")
    ip_az, ip_priv, ip_cgnat = (
        _classify_ip_or_host(resolved_ip) if resolved_ip else (False, False, False)
    )
    az = h_az or ip_az
    priv = h_priv or ip_priv
    cgnat = h_cgnat or ip_cgnat
    return {
        "isUnsafe": az or priv or cgnat,
        "isAzureWireserver": az,
        "isStandardPrivate": priv,
        "isNonHttpProtocol": False,
    }


def simulate_destination_lifecycle(
    *,
    initial_url: str,
    initial_method: str,
    soft_deleted: bool,
    mode: str,
    updated_url: str | None = None,
    updated_method: str | None = None,
) -> dict[str, Any]:
    vulns: list[str] = []
    init_ssrf = _evaluate_url_ssrf(initial_url)
    create_accepted = True
    update_accepted = (updated_url is not None) or (updated_method is not None)
    eff_url = initial_url
    cfg_method = initial_method
    ssrf_blocked = False

    if mode == "head":
        if init_ssrf["isStandardPrivate"] or init_ssrf["isNonHttpProtocol"]:
            create_accepted = False
            ssrf_blocked = True
        elif init_ssrf["isAzureWireserver"]:
            vulns.append("create-azure-wireserver-ssrf-gap")

        if create_accepted and updated_url is not None:
            upd_ssrf = _evaluate_url_ssrf(updated_url)
            eff_url = updated_url
            update_accepted = True
            if upd_ssrf["isUnsafe"]:
                vulns.append("update-destination-ssrf-bypass")
        if create_accepted and updated_method is not None:
            cfg_method = updated_method
            update_accepted = True

        if not create_accepted:
            return {
                "createAccepted": False,
                "updateAccepted": False,
                "configuredMethod": cfg_method,
                "deliveredMethod": None,
                "deliveryAttempted": False,
                "ssrfBlocked": ssrf_blocked,
                "deliveredToSoftDeleted": False,
                "methodMismatch": False,
                "vulnerabilitiesTriggered": vulns,
            }

        if soft_deleted:
            vulns.append("soft-deleted-destination-delivered")
        delivered_method = "POST"
        mismatch = cfg_method != delivered_method
        if mismatch:
            vulns.append("hardcoded-post-method")
        return {
            "createAccepted": create_accepted,
            "updateAccepted": update_accepted,
            "configuredMethod": cfg_method,
            "deliveredMethod": delivered_method,
            "deliveryAttempted": True,
            "ssrfBlocked": ssrf_blocked,
            "deliveredToSoftDeleted": soft_deleted,
            "methodMismatch": mismatch,
            "vulnerabilitiesTriggered": vulns,
        }

    # Patched
    if init_ssrf["isUnsafe"]:
        return {
            "createAccepted": False,
            "updateAccepted": False,
            "configuredMethod": cfg_method,
            "deliveredMethod": None,
            "deliveryAttempted": False,
            "ssrfBlocked": True,
            "deliveredToSoftDeleted": False,
            "methodMismatch": False,
            "vulnerabilitiesTriggered": vulns,
        }

    if updated_url is not None:
        upd_ssrf = _evaluate_url_ssrf(updated_url)
        if upd_ssrf["isUnsafe"]:
            update_accepted = False
            ssrf_blocked = True
        else:
            eff_url = updated_url
            update_accepted = True
    if updated_method is not None and (updated_url is None or update_accepted):
        cfg_method = updated_method
        update_accepted = True

    if soft_deleted:
        return {
            "createAccepted": create_accepted,
            "updateAccepted": update_accepted,
            "configuredMethod": cfg_method,
            "deliveredMethod": None,
            "deliveryAttempted": False,
            "ssrfBlocked": ssrf_blocked,
            "deliveredToSoftDeleted": False,
            "methodMismatch": False,
            "vulnerabilitiesTriggered": vulns,
        }

    _ = eff_url
    return {
        "createAccepted": create_accepted,
        "updateAccepted": update_accepted,
        "configuredMethod": cfg_method,
        "deliveredMethod": cfg_method,
        "deliveryAttempted": True,
        "ssrfBlocked": ssrf_blocked,
        "deliveredToSoftDeleted": False,
        "methodMismatch": False,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_webhook_delivery(
    *,
    url: str,
    custom_headers: dict[str, str],
    computed_signature: str,
    mode: str,
    redirect_to_url: str | None = None,
    resolved_ip: str | None = None,
) -> dict[str, Any]:
    vulns: list[str] = []
    target_ssrf = _evaluate_url_ssrf(url, resolved_ip)

    if mode == "head":
        if target_ssrf["isStandardPrivate"] or target_ssrf["isNonHttpProtocol"]:
            return {
                "deliveryStatus": "blocked",
                "errorCode": "SSRF_BLOCKED",
                "finalSignatureSent": None,
                "signatureOverwritten": False,
                "ssrfBlocked": True,
                "azureWireserverExposed": False,
                "vulnerabilitiesTriggered": vulns,
            }

        azure_exposed = False
        if target_ssrf["isAzureWireserver"]:
            azure_exposed = True
            vulns.append("azure-wireserver-ssrf-gap")

        final_sig = computed_signature
        sig_overwritten = False
        for k, v in custom_headers.items():
            if k.lower() == "metorial-signature":
                final_sig = v
                if v != computed_signature:
                    sig_overwritten = True
                    vulns.append("signature-header-overwrite")

        if redirect_to_url:
            init_proto = urlsplit(url).scheme
            redir_ssrf = _evaluate_url_ssrf(redirect_to_url)
            redir_proto = urlsplit(redirect_to_url).scheme or None
            if redir_proto is not None and redir_proto != init_proto:
                vulns.append("cross-protocol-redirect-crash")
                return {
                    "deliveryStatus": "crashed",
                    "errorCode": "ERR_INVALID_PROTOCOL",
                    "finalSignatureSent": final_sig,
                    "signatureOverwritten": sig_overwritten,
                    "ssrfBlocked": False,
                    "azureWireserverExposed": azure_exposed,
                    "vulnerabilitiesTriggered": vulns,
                }
            if redir_ssrf["isUnsafe"]:
                if redir_ssrf["isAzureWireserver"]:
                    azure_exposed = True
                vulns.append("redirect-ssrf-bypass")

        return {
            "deliveryStatus": "delivered",
            "errorCode": None,
            "finalSignatureSent": final_sig,
            "signatureOverwritten": sig_overwritten,
            "ssrfBlocked": False,
            "azureWireserverExposed": azure_exposed,
            "vulnerabilitiesTriggered": vulns,
        }

    # Patched
    if target_ssrf["isUnsafe"]:
        return {
            "deliveryStatus": "blocked",
            "errorCode": "SSRF_BLOCKED",
            "finalSignatureSent": None,
            "signatureOverwritten": False,
            "ssrfBlocked": True,
            "azureWireserverExposed": False,
            "vulnerabilitiesTriggered": vulns,
        }

    if redirect_to_url:
        init_proto = urlsplit(url).scheme
        redir_ssrf = _evaluate_url_ssrf(redirect_to_url)
        if redir_ssrf["isUnsafe"]:
            return {
                "deliveryStatus": "blocked",
                "errorCode": (
                    "INVALID_REDIRECT_PROTOCOL"
                    if redir_ssrf["isNonHttpProtocol"]
                    else "SSRF_BLOCKED"
                ),
                "finalSignatureSent": None,
                "signatureOverwritten": False,
                "ssrfBlocked": True,
                "azureWireserverExposed": False,
                "vulnerabilitiesTriggered": vulns,
            }
        redir_proto = urlsplit(redirect_to_url).scheme
        if init_proto == "https" and redir_proto == "http":
            return {
                "deliveryStatus": "blocked",
                "errorCode": "PROTOCOL_DOWNGRADE_BLOCKED",
                "finalSignatureSent": None,
                "signatureOverwritten": False,
                "ssrfBlocked": False,
                "azureWireserverExposed": False,
                "vulnerabilitiesTriggered": vulns,
            }

    return {
        "deliveryStatus": "delivered",
        "errorCode": None,
        "finalSignatureSent": computed_signature,
        "signatureOverwritten": False,
        "ssrfBlocked": False,
        "azureWireserverExposed": False,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_state_machine(
    *,
    destination_count: int,
    queue_redeliveries: int,
    failure_code: str,
    failure_message: str,
    single_attempt_success: bool,
    mode: str,
) -> dict[str, Any]:
    vulns: list[str] = []
    dest_count = max(0, int(destination_count))
    redeliv = max(0, int(queue_redeliveries))
    has_prior_failure = bool(failure_code.strip() or failure_message.strip())

    if dest_count == 0:
        if has_prior_failure:
            if mode == "head":
                vulns.append("no-destination-status-overwrite")
                return {
                    "finalEventStatus": "no_destination",
                    "attemptCount": 0,
                    "completedCounter": 0,
                    "distinctCompletedDestinations": 0,
                    "payloadPrematurelyCleared": False,
                    "cleanupRowsMatched": 0,
                    "noDestinationOverwrite": True,
                    "preservedFailureCode": None,
                    "vulnerabilitiesTriggered": vulns,
                }
            return {
                "finalEventStatus": "failed",
                "attemptCount": 1,
                "completedCounter": 0,
                "distinctCompletedDestinations": 0,
                "payloadPrematurelyCleared": False,
                "cleanupRowsMatched": 1,
                "noDestinationOverwrite": False,
                "preservedFailureCode": failure_code,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "finalEventStatus": "no_destination",
            "attemptCount": 0,
            "completedCounter": 0,
            "distinctCompletedDestinations": 0,
            "payloadPrematurelyCleared": False,
            "cleanupRowsMatched": 0 if mode == "head" else 1,
            "noDestinationOverwrite": False,
            "preservedFailureCode": None,
            "vulnerabilitiesTriggered": vulns,
        }

    distinct_done = 1 if redeliv > 0 else dest_count
    attempt_count = 0 if mode == "head" else 1
    if mode == "head":
        vulns.append("attempt-count-zero-on-terminal")

    completed_counter = distinct_done + redeliv if mode == "head" else distinct_done
    all_distinct = distinct_done >= dest_count
    payload_cleared = completed_counter >= dest_count
    premature = payload_cleared and (not all_distinct)
    if premature:
        vulns.append("non-idempotent-counter-clears-payload")

    cleanup_rows = 0 if mode == "head" else dest_count
    if mode == "head":
        vulns.append("cleanup-wrong-id-column-zero-rows")

    if premature:
        status = "delivered" if single_attempt_success else "failed"
    elif not all_distinct:
        status = "in_progress"
    else:
        status = "delivered" if single_attempt_success else "failed"

    preserved_code = (
        failure_code if (not single_attempt_success) and failure_code.strip() else None
    )

    return {
        "finalEventStatus": status,
        "attemptCount": attempt_count,
        "completedCounter": completed_counter,
        "distinctCompletedDestinations": distinct_done,
        "payloadPrematurelyCleared": premature,
        "cleanupRowsMatched": cleanup_rows,
        "noDestinationOverwrite": False,
        "preservedFailureCode": preserved_code,
        "vulnerabilitiesTriggered": vulns,
    }


# ---------------------------------------------------------------------------
# Rust / Go / CLI / Proto
# ---------------------------------------------------------------------------


def simulate_cargo_bay(
    *,
    jwt_allowed_repos: list[str],
    requested_repo: str,
    raw_digest: str,
    upstream_status: int,
    mode: str,
    cached_in_repo: str | None = None,
    actual_sha256_matches: bool = True,
) -> dict[str, Any]:
    vulns: list[str] = []
    digest_valid = bool(VALID_OCI_DIGEST_RE.match(raw_digest))
    has_traversal = (".." in raw_digest) or ("/" in raw_digest) or ("\\" in raw_digest)
    exact_jwt = requested_repo in jwt_allowed_repos
    prefix_jwt = any(r and requested_repo.startswith(r) for r in jwt_allowed_repos)

    if mode == "head":
        if has_traversal:
            vulns.append("digest-path-traversal")
            return {
                "httpStatus": 200,
                "servedFromCache": True,
                "crossTenantCacheLeak": False,
                "digestPathTraversal": True,
                "cachePoisoned": False,
                "jwtScopeBypass": not exact_jwt,
                "upstreamStatusMasked": False,
                "vulnerabilitiesTriggered": vulns,
            }
        jwt_bypass = False
        if not exact_jwt:
            if prefix_jwt:
                jwt_bypass = True
                vulns.append("jwt-repo-prefix-bypass")
            else:
                return {
                    "httpStatus": 403,
                    "servedFromCache": False,
                    "crossTenantCacheLeak": False,
                    "digestPathTraversal": False,
                    "cachePoisoned": False,
                    "jwtScopeBypass": False,
                    "upstreamStatusMasked": False,
                    "vulnerabilitiesTriggered": vulns,
                }
        if cached_in_repo:
            cross_tenant = cached_in_repo != requested_repo and upstream_status != 200
            if cross_tenant:
                vulns.append("cross-tenant-cas-cache-leak")
            return {
                "httpStatus": 200,
                "servedFromCache": True,
                "crossTenantCacheLeak": cross_tenant,
                "digestPathTraversal": False,
                "cachePoisoned": False,
                "jwtScopeBypass": jwt_bypass,
                "upstreamStatusMasked": False,
                "vulnerabilitiesTriggered": vulns,
            }
        if upstream_status >= 400:
            masked = upstream_status != 500
            if masked:
                vulns.append("upstream-status-masked-500")
            return {
                "httpStatus": 500,
                "servedFromCache": False,
                "crossTenantCacheLeak": False,
                "digestPathTraversal": False,
                "cachePoisoned": False,
                "jwtScopeBypass": jwt_bypass,
                "upstreamStatusMasked": masked,
                "vulnerabilitiesTriggered": vulns,
            }
        if not actual_sha256_matches:
            vulns.append("unverified-blob-cache-poisoning")
            return {
                "httpStatus": 200,
                "servedFromCache": False,
                "crossTenantCacheLeak": False,
                "digestPathTraversal": False,
                "cachePoisoned": True,
                "jwtScopeBypass": jwt_bypass,
                "upstreamStatusMasked": False,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "httpStatus": 200,
            "servedFromCache": False,
            "crossTenantCacheLeak": False,
            "digestPathTraversal": False,
            "cachePoisoned": False,
            "jwtScopeBypass": jwt_bypass,
            "upstreamStatusMasked": False,
            "vulnerabilitiesTriggered": vulns,
        }

    # Patched
    if not digest_valid:
        return {
            "httpStatus": 400,
            "servedFromCache": False,
            "crossTenantCacheLeak": False,
            "digestPathTraversal": False,
            "cachePoisoned": False,
            "jwtScopeBypass": False,
            "upstreamStatusMasked": False,
            "vulnerabilitiesTriggered": vulns,
        }
    if not exact_jwt:
        return {
            "httpStatus": 403,
            "servedFromCache": False,
            "crossTenantCacheLeak": False,
            "digestPathTraversal": False,
            "cachePoisoned": False,
            "jwtScopeBypass": False,
            "upstreamStatusMasked": False,
            "vulnerabilitiesTriggered": vulns,
        }
    if cached_in_repo:
        if cached_in_repo == requested_repo or upstream_status == 200:
            return {
                "httpStatus": 200,
                "servedFromCache": True,
                "crossTenantCacheLeak": False,
                "digestPathTraversal": False,
                "cachePoisoned": False,
                "jwtScopeBypass": False,
                "upstreamStatusMasked": False,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "httpStatus": upstream_status,
            "servedFromCache": False,
            "crossTenantCacheLeak": False,
            "digestPathTraversal": False,
            "cachePoisoned": False,
            "jwtScopeBypass": False,
            "upstreamStatusMasked": False,
            "vulnerabilitiesTriggered": vulns,
        }
    if upstream_status >= 400:
        return {
            "httpStatus": upstream_status,
            "servedFromCache": False,
            "crossTenantCacheLeak": False,
            "digestPathTraversal": False,
            "cachePoisoned": False,
            "jwtScopeBypass": False,
            "upstreamStatusMasked": False,
            "vulnerabilitiesTriggered": vulns,
        }
    if not actual_sha256_matches:
        return {
            "httpStatus": 502,
            "servedFromCache": False,
            "crossTenantCacheLeak": False,
            "digestPathTraversal": False,
            "cachePoisoned": False,
            "jwtScopeBypass": False,
            "upstreamStatusMasked": False,
            "vulnerabilitiesTriggered": vulns,
        }
    return {
        "httpStatus": 200,
        "servedFromCache": False,
        "crossTenantCacheLeak": False,
        "digestPathTraversal": False,
        "cachePoisoned": False,
        "jwtScopeBypass": False,
        "upstreamStatusMasked": False,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_object_storage_azure(
    *,
    requester_tenant: str,
    requester_object: str,
    target_tenant: str,
    target_object: str,
    purpose: str,
    mode: str,
) -> dict[str, Any]:
    vulns: list[str] = []
    same_obj = requester_tenant == target_tenant and requester_object == target_object
    cross_tenant = requester_tenant != target_tenant

    if mode == "head":
        perms = "rl" if purpose == "retrieve" else "racwdl"
        vulns.append("azure-container-scoped-sas")
        if not same_obj:
            vulns.append(
                "azure-cross-tenant-sas-access"
                if cross_tenant
                else "azure-cross-object-sas-access"
            )
        return {
            "sasResourceScope": "container",
            "sasPermissions": perms,
            "targetAccessAllowed": True,
            "crossTenantAccessAllowed": cross_tenant,
            "httpStatus": 200,
            "vulnerabilitiesTriggered": vulns,
        }

    perms = "r" if purpose == "retrieve" else "cw"
    if not same_obj:
        return {
            "sasResourceScope": "blob",
            "sasPermissions": perms,
            "targetAccessAllowed": False,
            "crossTenantAccessAllowed": False,
            "httpStatus": 403,
            "vulnerabilitiesTriggered": vulns,
        }
    return {
        "sasResourceScope": "blob",
        "sasPermissions": perms,
        "targetAccessAllowed": True,
        "crossTenantAccessAllowed": False,
        "httpStatus": 200,
        "vulnerabilitiesTriggered": vulns,
    }


def _rust_with_meta_json_extension(key: str) -> str:
    slash = key.rfind("/")
    dir_part = "" if slash == -1 else key[: slash + 1]
    file_part = key if slash == -1 else key[slash + 1 :]
    dot = file_part.rfind(".")
    stem = file_part[:dot] if dot > 0 else file_part
    return f"{dir_part}{stem}.meta.json"


def simulate_object_storage_local_meta(
    *,
    keys_to_put: list[str],
    key_to_read: str,
    mode: str,
    key_to_delete: str | None = None,
) -> dict[str, Any]:
    vulns: list[str] = []

    def is_unsafe(k: str) -> bool:
        return (".." in k) or k.startswith("/") or ("\\" in k) or ("\x00" in k)

    if mode == "head":
        blobs: dict[str, str] = {}
        metas: dict[str, str] = {}
        sidecar_collision = False
        for k in keys_to_put:
            meta_path = _rust_with_meta_json_extension(k)
            existing_owner = metas.get(meta_path)
            if existing_owner is not None and existing_owner != k:
                sidecar_collision = True
                if "local-meta-sidecar-collision" not in vulns:
                    vulns.append("local-meta-sidecar-collision")
            blobs[k] = k
            metas[meta_path] = k
        if key_to_delete:
            blobs.pop(key_to_delete, None)
            metas.pop(_rust_with_meta_json_extension(key_to_delete), None)
        read_meta_path = _rust_with_meta_json_extension(key_to_read)
        obj_exists = key_to_read in blobs
        meta_owner = metas.get(read_meta_path)
        meta_found = meta_owner is not None
        orphaned = obj_exists and (not meta_found)
        if orphaned:
            vulns.append("local-metadata-deleted-by-sibling")
        if meta_found and meta_owner != key_to_read:
            sidecar_collision = True
            if "local-meta-sidecar-collision" not in vulns:
                vulns.append("local-meta-sidecar-collision")
        return {
            "objectExists": obj_exists,
            "metadataFound": meta_found,
            "metadataOwnerKey": meta_owner,
            "orphanedMetadataReturned": orphaned,
            "sidecarCollision": sidecar_collision,
            "vulnerabilitiesTriggered": vulns,
        }

    blobs = {}
    metas = {}
    for k in keys_to_put:
        if is_unsafe(k) or k.endswith(".meta.json"):
            continue
        blobs[k] = k
        metas[f"{k}.meta.json"] = k
    if key_to_delete and not is_unsafe(key_to_delete):
        blobs.pop(key_to_delete, None)
        metas.pop(f"{key_to_delete}.meta.json", None)
    if is_unsafe(key_to_read):
        return {
            "objectExists": False,
            "metadataFound": False,
            "metadataOwnerKey": None,
            "orphanedMetadataReturned": False,
            "sidecarCollision": False,
            "vulnerabilitiesTriggered": vulns,
        }
    meta_owner = metas.get(f"{key_to_read}.meta.json")
    return {
        "objectExists": key_to_read in blobs,
        "metadataFound": meta_owner is not None,
        "metadataOwnerKey": meta_owner,
        "orphanedMetadataReturned": False,
        "sidecarCollision": False,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_object_storage_lock(
    *,
    scenario: str,
    owner_a: str,
    owner_b: str,
    mode: str,
) -> dict[str, Any]:
    vulns: list[str] = []
    if scenario == "dual-acquire":
        if mode == "head":
            vulns.append("lock-toctou-dual-acquire")
            return {
                "ownerAAcquired": True,
                "ownerBAcquired": True,
                "mutualExclusionViolated": True,
                "foreignLockDeleted": False,
                "activeHolderAfterScenario": owner_b,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "ownerAAcquired": True,
            "ownerBAcquired": False,
            "mutualExclusionViolated": False,
            "foreignLockDeleted": False,
            "activeHolderAfterScenario": owner_a,
            "vulnerabilitiesTriggered": vulns,
        }

    if mode == "head":
        vulns.append("lock-unconditional-foreign-release")
        return {
            "ownerAAcquired": True,
            "ownerBAcquired": True,
            "mutualExclusionViolated": False,
            "foreignLockDeleted": True,
            "activeHolderAfterScenario": None,
            "vulnerabilitiesTriggered": vulns,
        }
    return {
        "ownerAAcquired": True,
        "ownerBAcquired": True,
        "mutualExclusionViolated": False,
        "foreignLockDeleted": False,
        "activeHolderAfterScenario": owner_b,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_cargo_hold(
    *,
    external_tenant_id: str,
    concurrent_deletes: int,
    file_bytes: int,
    mode: str,
) -> dict[str, Any]:
    vulns: list[str] = []
    tenant_safe = bool(SAFE_TENANT_ID_RE.match(external_tenant_id))
    deletes = max(0, int(concurrent_deletes))
    nbytes = max(0, int(file_bytes))

    if mode == "head":
        escape = not tenant_safe
        if escape:
            vulns.append("cargo-hold-tenant-path-escape")
        remaining = nbytes - deletes * nbytes
        underflow = deletes > 1 and nbytes > 0
        if underflow:
            vulns.append("cargo-hold-concurrent-delete-quota-underflow")
        return {
            "requestRejected": False,
            "tenantPathEscape": escape,
            "successfulDeletes": deletes,
            "finalUsedBytes": remaining,
            "quotaUnderflow": underflow,
            "vulnerabilitiesTriggered": vulns,
        }

    if not tenant_safe:
        return {
            "requestRejected": True,
            "tenantPathEscape": False,
            "successfulDeletes": 0,
            "finalUsedBytes": nbytes,
            "quotaUnderflow": False,
            "vulnerabilitiesTriggered": vulns,
        }
    succ = 1 if deletes > 0 else 0
    return {
        "requestRejected": False,
        "tenantPathEscape": False,
        "successfulDeletes": succ,
        "finalUsedBytes": max(0, nbytes - succ * nbytes),
        "quotaUnderflow": False,
        "vulnerabilitiesTriggered": vulns,
    }


def simulate_go_and_proto(
    *,
    scenario: str,
    mode: str,
    target_url: str | None = None,
    redirect_url: str | None = None,
) -> dict[str, Any]:
    vulns: list[str] = []

    if scenario == "sandbox-redirect":
        t_origin = _url_origin(target_url or "https://api.metorial.com/v1/sandboxes")
        r_origin = _url_origin(redirect_url or "https://attacker.example/steal")
        cross_origin = t_origin != r_origin
        if mode == "head":
            if cross_origin:
                vulns.append("go-sdk-cross-origin-auth-leak")
            return {
                "blocked": False,
                "crashOrPanic": False,
                "credentialLeaked": cross_origin,
                "commandInjection": False,
                "handledGracefully": not cross_origin,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "blocked": cross_origin,
            "crashOrPanic": False,
            "credentialLeaked": False,
            "commandInjection": False,
            "handledGracefully": True,
            "vulnerabilitiesTriggered": vulns,
        }

    if scenario == "management-instance-nil":
        if mode == "head":
            vulns.append("go-sdk-nil-pointer-panic")
            return {
                "blocked": False,
                "crashOrPanic": True,
                "credentialLeaked": False,
                "commandInjection": False,
                "handledGracefully": False,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "blocked": True,
            "crashOrPanic": False,
            "credentialLeaked": False,
            "commandInjection": False,
            "handledGracefully": True,
            "vulnerabilitiesTriggered": vulns,
        }

    if scenario == "cli-browser-open":
        raw_url = target_url or "https://app.metorial.com/auth&calc"
        has_shell_meta = bool(SHELL_META_RE.search(raw_url))
        parts = urlsplit(raw_url)
        scheme_safe = parts.scheme == "https" or (
            parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1")
        )
        malicious = has_shell_meta or (not scheme_safe)
        if mode == "head":
            if has_shell_meta:
                vulns.append("cli-browser-command-injection")
            elif not scheme_safe:
                vulns.append("cli-browser-unsafe-scheme")
            return {
                "blocked": False,
                "crashOrPanic": False,
                "credentialLeaked": False,
                "commandInjection": has_shell_meta,
                "handledGracefully": not malicious,
                "vulnerabilitiesTriggered": vulns,
            }
        if malicious:
            return {
                "blocked": True,
                "crashOrPanic": False,
                "credentialLeaked": False,
                "commandInjection": False,
                "handledGracefully": True,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "blocked": False,
            "crashOrPanic": False,
            "credentialLeaked": False,
            "commandInjection": False,
            "handledGracefully": True,
            "vulnerabilitiesTriggered": vulns,
        }

    if scenario == "proto-null-input":
        if mode == "head":
            vulns.append("proto-null-input-typeerror")
            return {
                "blocked": False,
                "crashOrPanic": True,
                "credentialLeaked": False,
                "commandInjection": False,
                "handledGracefully": False,
                "vulnerabilitiesTriggered": vulns,
            }
        return {
            "blocked": False,
            "crashOrPanic": False,
            "credentialLeaked": False,
            "commandInjection": False,
            "handledGracefully": True,
            "vulnerabilitiesTriggered": vulns,
        }

    # webhook-get-body
    if mode == "head":
        vulns.append("webhook-get-with-body-crash")
        return {
            "blocked": False,
            "crashOrPanic": True,
            "credentialLeaked": False,
            "commandInjection": False,
            "handledGracefully": False,
            "vulnerabilitiesTriggered": vulns,
        }
    return {
        "blocked": False,
        "crashOrPanic": False,
        "credentialLeaked": False,
        "commandInjection": False,
        "handledGracefully": True,
        "vulnerabilitiesTriggered": vulns,
    }


# ---------------------------------------------------------------------------
# 60-Case Verification Suite (exact parity with src/engine/evalSuite.ts)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvalCaseDef:
    id: str
    repo: str
    subsystem: str
    run: Callable[[str], CanonicalMap]
    expect_head: Callable[[CanonicalMap], bool]
    expect_patched: Callable[[CanonicalMap], bool]


def _build_eval_cases() -> list[EvalCaseDef]:
    cases: list[EvalCaseDef] = [
        # OUTPOST (17)
        EvalCaseDef(
            id="OUT-01",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "blockedStatus": r["blockedStatus"] or 0,
                    "classification": r["classification"],
                    "middlewareExecuted": r["middlewareExecuted"],
                    "piiRedacted": r["piiRedacted"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_classify_request(
                    method="POST",
                    path="/connect/mcp",
                    authorization="Bearer tok_live",
                    raw_body='[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"ssn":"123-45-6789"}}]',
                    mode=m,
                )
            ),
            expect_head=lambda s: s["classification"] == "passthrough"
            and s["piiRedacted"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["classification"] == "rejected"
            and s["blockedStatus"] == 400
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-02",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "blockedStatus": r["blockedStatus"] or 0,
                    "classification": r["classification"],
                    "middlewareExecuted": r["middlewareExecuted"],
                    "upstreamReached": r["upstreamReached"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_classify_request(
                    method="POST",
                    path="/connect/mcp",
                    authorization="Bearer tok_live",
                    content_encoding="gzip",
                    raw_body="<gzip-compressed-bytes>",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["classification"] == "passthrough"
            and s["upstreamReached"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["classification"] == "rejected"
            and s["blockedStatus"] == 415
            and s["upstreamReached"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-03",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "blockedStatus": r["blockedStatus"] or 0,
                    "classification": r["classification"],
                    "middlewareExecuted": r["middlewareExecuted"],
                    "piiRedacted": r["piiRedacted"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_classify_request(
                    method="POST",
                    path="/connect/mcp",
                    connection_token_query="conn_secret_abc",
                    raw_body='{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
                    mode=m,
                )
            ),
            expect_head=lambda s: s["classification"] == "passthrough"
            and s["middlewareExecuted"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["classification"] == "mcp_post"
            and s["middlewareExecuted"] is True
            and s["piiRedacted"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-04",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "blockedStatus": r["blockedStatus"] or 0,
                    "classification": r["classification"],
                    "upstreamReached": r["upstreamReached"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_classify_request(
                    method="GET",
                    path="/connect/mcp",
                    authorization="Bearer tok_live",
                    accept="application/json",
                    raw_body="",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["classification"] == "mcp_get" and s["vulnCount"] == 1,
            expect_patched=lambda s: s["classification"] == "rejected"
            and s["blockedStatus"] == 406
            and s["upstreamReached"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-05",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "blockedStatus": r["blockedStatus"] or 0,
                    "classification": r["classification"],
                    "upstreamReached": r["upstreamReached"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_classify_request(
                    method="POST",
                    path="/connect/mcp",
                    authorization="Bearer tok_live",
                    raw_body='{"jsonrpc":"2.0", broken',
                    mode=m,
                )
            ),
            expect_head=lambda s: s["classification"] == "passthrough"
            and s["upstreamReached"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["classification"] == "rejected"
            and s["blockedStatus"] == 400
            and s["upstreamReached"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-06",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "blockedStatus": r["blockedStatus"] or 0,
                    "classification": r["classification"],
                    "upstreamReached": r["upstreamReached"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_classify_request(
                    method="POST",
                    path="/connect/mcp",
                    raw_body='{"jsonrpc":"2.0","id":9,"method":"ping"}',
                    mode=m,
                )
            ),
            expect_head=lambda s: s["classification"] == "passthrough"
            and s["upstreamReached"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["classification"] == "rejected"
            and s["blockedStatus"] == 401
            and s["upstreamReached"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-07",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "blockedStatus": r["blockedStatus"] or 0,
                    "classification": r["classification"],
                    "middlewareExecuted": r["middlewareExecuted"],
                    "piiRedacted": r["piiRedacted"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_classify_request(
                    method="POST",
                    path="/connect/mcp",
                    authorization="Bearer tok_live",
                    accept="application/json, text/event-stream",
                    raw_body='{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
                    mode=m,
                )
            ),
            expect_head=lambda s: s["classification"] == "mcp_post"
            and s["middlewareExecuted"] is True
            and s["piiRedacted"] is True
            and s["vulnCount"] == 0,
            expect_patched=lambda s: s["classification"] == "mcp_post"
            and s["middlewareExecuted"] is True
            and s["piiRedacted"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-08",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "frameCount": len(r["frames"]),
                    "spuriousSplitDetected": r["spuriousSplitDetected"],
                    "unparsedRawPassthroughCount": r["unparsedRawPassthroughCount"],
                }
            )(
                simulate_sse_chunks(
                    [
                        "event: message\r",
                        '\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\r\n\r\n',
                    ],
                    m,
                )
            ),
            expect_head=lambda s: s["frameCount"] == 2
            and s["spuriousSplitDetected"] is True
            and s["unparsedRawPassthroughCount"] == 1,
            expect_patched=lambda s: s["frameCount"] == 1
            and s["spuriousSplitDetected"] is False
            and s["unparsedRawPassthroughCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-09",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "frameCount": len(r["frames"]),
                    "spuriousSplitDetected": r["spuriousSplitDetected"],
                    "unparsedRawPassthroughCount": r["unparsedRawPassthroughCount"],
                }
            )(
                simulate_sse_chunks(
                    [
                        'event: message\r\ndata: {"jsonrpc":"2.0","id":1,\r',
                        '\ndata: "result":{"secret":"s3cr3t"}}\r\n\r\n',
                    ],
                    m,
                )
            ),
            expect_head=lambda s: s["frameCount"] == 2
            and s["spuriousSplitDetected"] is True
            and s["unparsedRawPassthroughCount"] == 2,
            expect_patched=lambda s: s["frameCount"] == 1
            and s["spuriousSplitDetected"] is False
            and s["unparsedRawPassthroughCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-10",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "matchedEventIndex": (
                        r["matchedEventIndex"] if r["matchedEventIndex"] is not None else -1
                    ),
                    "matchedFrameKind": r["matchedFrameKind"],
                    "middlewareExecuted": r["intermediateMiddlewareExecutedCount"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_post_sse_exchange(
                    client_request_id=1,
                    upstream_content_type="text/event-stream; charset=utf-8",
                    upstream_http_status=200,
                    events=[
                        {"id": 1, "method": "sampling/createMessage"},
                        {"id": 1, "result": {"answer": 42}},
                    ],
                    mode=m,
                )
            ),
            expect_head=lambda s: s["matchedEventIndex"] == 0
            and s["matchedFrameKind"] == "server_request_hijack"
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["matchedEventIndex"] == 1
            and s["matchedFrameKind"] == "reply"
            and s["middlewareExecuted"] == 1
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-11",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "bypassed": r["intermediateMiddlewareBypassedCount"],
                    "executed": r["intermediateMiddlewareExecutedCount"],
                    "matchedEventIndex": (
                        r["matchedEventIndex"] if r["matchedEventIndex"] is not None else -1
                    ),
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_post_sse_exchange(
                    client_request_id="req-5",
                    upstream_content_type="text/event-stream",
                    upstream_http_status=200,
                    events=[
                        {"method": "notifications/progress"},
                        {"method": "notifications/message"},
                        {"id": "req-5", "result": {"done": True}},
                    ],
                    mode=m,
                )
            ),
            expect_head=lambda s: s["bypassed"] == 2
            and s["executed"] == 0
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["bypassed"] == 0
            and s["executed"] == 2
            and s["matchedEventIndex"] == 2
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-12",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "matchedEventIndex": (
                        r["matchedEventIndex"] if r["matchedEventIndex"] is not None else -1
                    ),
                    "recognizedMediaType": r["recognizedMediaType"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_post_sse_exchange(
                    client_request_id=7,
                    upstream_content_type="Text/Event-Stream; charset=UTF-8",
                    upstream_http_status=200,
                    events=[{"id": 7, "result": {"ok": True}}],
                    mode=m,
                )
            ),
            expect_head=lambda s: s["recognizedMediaType"] == "unrecognized"
            and s["matchedEventIndex"] == -1
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["recognizedMediaType"] == "sse"
            and s["matchedEventIndex"] == 0
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-13",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "clientHttpStatus": r["clientHttpStatus"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                    "wwwAuthenticatePreserved": r["wwwAuthenticatePreserved"],
                }
            )(
                simulate_post_sse_exchange(
                    client_request_id=1,
                    upstream_content_type="application/json",
                    upstream_http_status=401,
                    events=[{"id": 1, "error": {"code": -32001, "message": "Unauthorized"}}],
                    mode=m,
                )
            ),
            expect_head=lambda s: s["clientHttpStatus"] == 200
            and s["wwwAuthenticatePreserved"] is False
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["clientHttpStatus"] == 401
            and s["wwwAuthenticatePreserved"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-14",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "signedByParentKey": r["signedByParentKey"],
                    "status": r["status"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_parent_adapter(
                    route="manifest",
                    param1="tenant_acme",
                    authenticated=False,
                    upstream_endpoint="https://parent.metorial.internal",
                    base_path="/v1/outpost/tenants",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["status"] == 200
            and s["signedByParentKey"] is True
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["status"] == 401
            and s["signedByParentKey"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-15",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "signedByParentKey": r["signedByParentKey"],
                    "status": r["status"],
                    "traversalEscapedBasePath": r["traversalEscapedBasePath"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_parent_adapter(
                    route="public-key",
                    param1="..%2F..%2Finternal%2Fadmin",
                    param2="key1",
                    authenticated=True,
                    upstream_endpoint="https://parent.metorial.internal",
                    base_path="/v1/outpost/tenants",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["status"] == 200
            and s["traversalEscapedBasePath"] is True
            and s["signedByParentKey"] is True
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["status"] == 400
            and s["traversalEscapedBasePath"] is False
            and s["signedByParentKey"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-16",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "accessGranted": r["accessGranted"],
                    "hostSpoofAccepted": r["hostSpoofAccepted"],
                    "httpStatus": r["httpStatus"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_request_auth_and_cors(
                    requested_service="admin-secrets",
                    granted_services=[],
                    signed_host="child-a.metorial.internal",
                    actual_host="child-b.metorial.internal",
                    forwarded_host="child-a.metorial.internal",
                    child_access_empty=True,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["accessGranted"] is True
            and s["hostSpoofAccepted"] is True
            and s["httpStatus"] == 200
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["accessGranted"] is False
            and s["hostSpoofAccepted"] is False
            and s["httpStatus"] == 401
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OUT-17",
            repo="metorial/outpost@a664c95",
            subsystem="outpost",
            run=lambda m: (
                lambda r: {
                    "corsAllowCredentials": r["corsAllowCredentials"],
                    "corsAllowedOrigin": r["corsAllowedOrigin"] or "none",
                    "varyOriginSet": r["varyOriginSet"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_request_auth_and_cors(
                    requested_service="mcp-proxy",
                    granted_services=["mcp-proxy"],
                    signed_host="gw.metorial.com",
                    actual_host="gw.metorial.com",
                    child_access_empty=False,
                    cors_origin="https://evil.attacker.example",
                    cors_allowlist=["*"],
                    mode=m,
                )
            ),
            expect_head=lambda s: s["corsAllowedOrigin"] == "https://evil.attacker.example"
            and s["corsAllowCredentials"] is True
            and s["varyOriginSet"] is False
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["corsAllowedOrigin"] == "*"
            and s["corsAllowCredentials"] is False
            and s["vulnCount"] == 0,
        ),
        # COSMOS (10)
        EvalCaseDef(
            id="COS-01",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "clientAuthPolicy": r["clientAuthPolicy"],
                    "handshakeAccepted": r["handshakeAccepted"],
                    "leakedCount": len(r["leakedSecretKeys"]),
                    "streamHijacked": r["streamHijacked"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_mtls_stream(
                    tls_enabled=True,
                    has_client_cert=False,
                    claimed_hostname="prod-worker-01",
                    target_node="prod-worker-01",
                    env_secrets={"DATABASE_URL": "pg://secret", "OPENAI_API_KEY": "sk-live"},
                    mode=m,
                )
            ),
            expect_head=lambda s: s["clientAuthPolicy"] == "NoClientCert"
            and s["handshakeAccepted"] is True
            and s["streamHijacked"] is True
            and s["leakedCount"] == 2,
            expect_patched=lambda s: s["clientAuthPolicy"] == "RequireAndVerifyClientCert"
            and s["handshakeAccepted"] is False
            and s["streamHijacked"] is False
            and s["leakedCount"] == 0
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="COS-02",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "leakedCount": len(r["leakedSecretKeys"]),
                    "streamHijacked": r["streamHijacked"],
                    "streamSlotOverwritten": r["streamSlotOverwritten"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_mtls_stream(
                    tls_enabled=True,
                    has_client_cert=True,
                    cert_common_name="staging-node-09",
                    claimed_hostname="prod-worker-01",
                    target_node="prod-worker-01",
                    env_secrets={"VAULT_TOKEN": "hvs.secret"},
                    mode=m,
                )
            ),
            expect_head=lambda s: s["streamHijacked"] is True
            and s["streamSlotOverwritten"] is True
            and s["leakedCount"] == 1,
            expect_patched=lambda s: s["streamHijacked"] is False
            and s["streamSlotOverwritten"] is False
            and s["leakedCount"] == 0
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="COS-03",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "authenticatedIdentity": r["authenticatedIdentity"] or "none",
                    "handshakeAccepted": r["handshakeAccepted"],
                    "leakedCount": len(r["leakedSecretKeys"]),
                    "streamHijacked": r["streamHijacked"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_mtls_stream(
                    tls_enabled=True,
                    has_client_cert=True,
                    cert_common_name="prod-worker-01",
                    claimed_hostname="prod-worker-01",
                    target_node="prod-worker-01",
                    env_secrets={"API_KEY": "secret"},
                    mode=m,
                )
            ),
            expect_head=lambda s: s["handshakeAccepted"] is True
            and s["authenticatedIdentity"] == "prod-worker-01"
            and s["streamHijacked"] is False
            and s["leakedCount"] == 0
            and s["vulnCount"] == 0,
            expect_patched=lambda s: s["handshakeAccepted"] is True
            and s["authenticatedIdentity"] == "prod-worker-01"
            and s["streamHijacked"] is False
            and s["leakedCount"] == 0
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="COS-04",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "firstOutageHour": (
                        r["firstOutageHour"] if r["firstOutageHour"] is not None else -1
                    ),
                    "liveReloads": r["liveReloads"],
                    "outageHours": r["outageHours"],
                    "renewalsOnDisk": r["renewalsOnDisk"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_vault_pki_timeline(
                    cert_ttl_hours=24,
                    renew_before_hours=4,
                    tick_interval_hours=1,
                    max_hours=48,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["firstOutageHour"] == 24
            and s["outageHours"] == 25
            and s["liveReloads"] == 0
            and int(s["renewalsOnDisk"]) >= 2
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["firstOutageHour"] == -1
            and s["outageHours"] == 0
            and s["liveReloads"] == s["renewalsOnDisk"]
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="COS-05",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "firstOutageHour": (
                        r["firstOutageHour"] if r["firstOutageHour"] is not None else -1
                    ),
                    "liveReloads": r["liveReloads"],
                    "outageHours": r["outageHours"],
                    "renewalsOnDisk": r["renewalsOnDisk"],
                }
            )(
                simulate_vault_pki_timeline(
                    cert_ttl_hours=12,
                    renew_before_hours=2,
                    tick_interval_hours=1,
                    max_hours=36,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["firstOutageHour"] == 12
            and s["outageHours"] == 25
            and s["liveReloads"] == 0
            and s["renewalsOnDisk"] == 3,
            expect_patched=lambda s: s["firstOutageHour"] == -1
            and s["outageHours"] == 0
            and s["liveReloads"] == 3
            and s["renewalsOnDisk"] == 3,
        ),
        EvalCaseDef(
            id="COS-06",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "outageHours": r["outageHours"],
                    "panicTriggered": r["panicTriggered"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_vault_pki_timeline(
                    cert_ttl_hours=12,
                    renew_before_hours=2,
                    tick_interval_hours=1,
                    max_hours=11,
                    malformed_vault_response=True,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["panicTriggered"] is True
            and int(s["outageHours"]) > 0
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["panicTriggered"] is False
            and s["outageHours"] == 0
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="COS-07",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "outageHours": r["outageHours"],
                    "panicTriggered": r["panicTriggered"],
                    "renewalsOnDisk": r["renewalsOnDisk"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_vault_pki_timeline(
                    cert_ttl_hours=24,
                    renew_before_hours=4,
                    tick_interval_hours=1,
                    max_hours=10,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["outageHours"] == 0
            and s["panicTriggered"] is False
            and s["renewalsOnDisk"] == 0
            and s["vulnCount"] == 0,
            expect_patched=lambda s: s["outageHours"] == 0
            and s["panicTriggered"] is False
            and s["renewalsOnDisk"] == 0
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="COS-08",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "concurrentSend": r["concurrentStreamSendViolation"],
                    "downtimeSec": r["downtimeUntilHeartbeatSec"],
                    "unlockedLenRace": r["unlockedLenMapRace"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_grpc_stream_chaos(
                    concurrent_deployments=4,
                    reconnect_overlap=False,
                    heartbeat_interval_sec=30,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["concurrentSend"] is True
            and s["unlockedLenRace"] is True
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["concurrentSend"] is False
            and s["unlockedLenRace"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="COS-09",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "concurrentSend": r["concurrentStreamSendViolation"],
                    "downtimeSec": r["downtimeUntilHeartbeatSec"],
                    "evictedLive": r["reconnectEvictedLiveStream"],
                    "unlockedLenRace": r["unlockedLenMapRace"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_grpc_stream_chaos(
                    concurrent_deployments=2,
                    reconnect_overlap=True,
                    heartbeat_interval_sec=45,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["evictedLive"] is True
            and s["downtimeSec"] == 45
            and s["concurrentSend"] is True
            and s["unlockedLenRace"] is True
            and s["vulnCount"] == 3,
            expect_patched=lambda s: s["evictedLive"] is False
            and s["downtimeSec"] == 0
            and s["concurrentSend"] is False
            and s["unlockedLenRace"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="COS-10",
            repo="metorial/cosmos@251381f",
            subsystem="cosmos",
            run=lambda m: (
                lambda r: {
                    "concurrentSend": r["concurrentStreamSendViolation"],
                    "evictedLive": r["reconnectEvictedLiveStream"],
                    "unlockedLenRace": r["unlockedLenMapRace"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_grpc_stream_chaos(
                    concurrent_deployments=1,
                    reconnect_overlap=False,
                    heartbeat_interval_sec=30,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["unlockedLenRace"] is True
            and s["concurrentSend"] is False
            and s["evictedLive"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["unlockedLenRace"] is False
            and s["concurrentSend"] is False
            and s["evictedLive"] is False
            and s["vulnCount"] == 0,
        ),
        # SIGNAL (12)
        EvalCaseDef(
            id="SIG-01",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "ssrfBlocked": r["ssrfBlocked"],
                    "updateAccepted": r["updateAccepted"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_destination_lifecycle(
                    initial_url="https://hooks.customer.example/events",
                    initial_method="POST",
                    updated_url="http://169.254.169.254/latest/meta-data/",
                    soft_deleted=False,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["updateAccepted"] is True
            and s["ssrfBlocked"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["updateAccepted"] is False
            and s["ssrfBlocked"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-02",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "configuredMethod": r["configuredMethod"],
                    "deliveredMethod": r["deliveredMethod"] or "none",
                    "methodMismatch": r["methodMismatch"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_destination_lifecycle(
                    initial_url="https://hooks.customer.example/events",
                    initial_method="PUT",
                    soft_deleted=False,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["configuredMethod"] == "PUT"
            and s["deliveredMethod"] == "POST"
            and s["methodMismatch"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["configuredMethod"] == "PUT"
            and s["deliveredMethod"] == "PUT"
            and s["methodMismatch"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-03",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "deliveredToSoftDeleted": r["deliveredToSoftDeleted"],
                    "deliveryAttempted": r["deliveryAttempted"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_destination_lifecycle(
                    initial_url="https://hooks.customer.example/events",
                    initial_method="POST",
                    soft_deleted=True,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["deliveryAttempted"] is True
            and s["deliveredToSoftDeleted"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["deliveryAttempted"] is False
            and s["deliveredToSoftDeleted"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-04",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "createAccepted": r["createAccepted"],
                    "ssrfBlocked": r["ssrfBlocked"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_destination_lifecycle(
                    initial_url="http://168.63.129.16/machine/?comp=goalstate",
                    initial_method="POST",
                    soft_deleted=False,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["createAccepted"] is True
            and s["ssrfBlocked"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["createAccepted"] is False
            and s["ssrfBlocked"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-05",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "finalSignatureSent": r["finalSignatureSent"] or "none",
                    "signatureOverwritten": r["signatureOverwritten"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_webhook_delivery(
                    url="https://hooks.customer.example/webhook",
                    custom_headers={"Metorial-Signature": "t=0,v1=forged_attacker_sig"},
                    computed_signature="t=1700000000,v1=authentic_hmac",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["signatureOverwritten"] is True
            and s["finalSignatureSent"] == "t=0,v1=forged_attacker_sig"
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["signatureOverwritten"] is False
            and s["finalSignatureSent"] == "t=1700000000,v1=authentic_hmac"
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-06",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "finalSignatureSent": r["finalSignatureSent"] or "none",
                    "signatureOverwritten": r["signatureOverwritten"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_webhook_delivery(
                    url="https://hooks.customer.example/webhook",
                    custom_headers={"metorial-signature": "forged-lower"},
                    computed_signature="v1=real_sig",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["signatureOverwritten"] is True
            and s["finalSignatureSent"] == "forged-lower"
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["signatureOverwritten"] is False
            and s["finalSignatureSent"] == "v1=real_sig"
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-07",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "deliveryStatus": r["deliveryStatus"],
                    "errorCode": r["errorCode"] or "none",
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_webhook_delivery(
                    url="https://hooks.customer.example/start",
                    redirect_to_url="http://hooks.customer.example/downgrade",
                    custom_headers={},
                    computed_signature="v1=real_sig",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["deliveryStatus"] == "crashed"
            and s["errorCode"] == "ERR_INVALID_PROTOCOL"
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["deliveryStatus"] == "blocked"
            and s["errorCode"] == "PROTOCOL_DOWNGRADE_BLOCKED"
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-08",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "azureWireserverExposed": r["azureWireserverExposed"],
                    "deliveryStatus": r["deliveryStatus"],
                    "ssrfBlocked": r["ssrfBlocked"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_webhook_delivery(
                    url="https://rebind.attacker.example/hook",
                    resolved_ip="168.63.129.16",
                    custom_headers={},
                    computed_signature="v1=real_sig",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["deliveryStatus"] == "delivered"
            and s["azureWireserverExposed"] is True
            and s["ssrfBlocked"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["deliveryStatus"] == "blocked"
            and s["azureWireserverExposed"] is False
            and s["ssrfBlocked"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-09",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "finalEventStatus": r["finalEventStatus"],
                    "noDestinationOverwrite": r["noDestinationOverwrite"],
                    "preservedFailureCode": r["preservedFailureCode"] or "none",
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_state_machine(
                    destination_count=0,
                    queue_redeliveries=0,
                    failure_code="HTTP_503",
                    failure_message="Upstream service unavailable",
                    single_attempt_success=False,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["finalEventStatus"] == "no_destination"
            and s["noDestinationOverwrite"] is True
            and s["preservedFailureCode"] == "none"
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["finalEventStatus"] == "failed"
            and s["noDestinationOverwrite"] is False
            and s["preservedFailureCode"] == "HTTP_503"
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="SIG-10",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "attemptCount": r["attemptCount"],
                    "cleanupRowsMatched": r["cleanupRowsMatched"],
                    "finalEventStatus": r["finalEventStatus"],
                }
            )(
                simulate_state_machine(
                    destination_count=4,
                    queue_redeliveries=0,
                    failure_code="",
                    failure_message="",
                    single_attempt_success=True,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["cleanupRowsMatched"] == 0 and s["attemptCount"] == 0,
            expect_patched=lambda s: s["cleanupRowsMatched"] == 4
            and s["attemptCount"] == 1
            and s["finalEventStatus"] == "delivered",
        ),
        EvalCaseDef(
            id="SIG-11",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "completedCounter": r["completedCounter"],
                    "distinctCompleted": r["distinctCompletedDestinations"],
                    "finalEventStatus": r["finalEventStatus"],
                    "payloadPrematurelyCleared": r["payloadPrematurelyCleared"],
                }
            )(
                simulate_state_machine(
                    destination_count=3,
                    queue_redeliveries=2,
                    failure_code="",
                    failure_message="",
                    single_attempt_success=True,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["completedCounter"] == 3
            and s["distinctCompleted"] == 1
            and s["payloadPrematurelyCleared"] is True,
            expect_patched=lambda s: s["completedCounter"] == 1
            and s["distinctCompleted"] == 1
            and s["payloadPrematurelyCleared"] is False
            and s["finalEventStatus"] == "in_progress",
        ),
        EvalCaseDef(
            id="SIG-12",
            repo="metorial/signal@b90112b",
            subsystem="signal",
            run=lambda m: (
                lambda r: {
                    "attemptCount": r["attemptCount"],
                    "cleanupRowsMatched": r["cleanupRowsMatched"],
                    "finalEventStatus": r["finalEventStatus"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_state_machine(
                    destination_count=1,
                    queue_redeliveries=0,
                    failure_code="",
                    failure_message="",
                    single_attempt_success=True,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["attemptCount"] == 0
            and s["cleanupRowsMatched"] == 0
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["attemptCount"] == 1
            and s["cleanupRowsMatched"] == 1
            and s["finalEventStatus"] == "delivered"
            and s["vulnCount"] == 0,
        ),
        # CARGO-BAY (6)
        EvalCaseDef(
            id="CGB-01",
            repo="metorial/cargo-bay@2c6591e",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "crossTenantCacheLeak": r["crossTenantCacheLeak"],
                    "httpStatus": r["httpStatus"],
                    "servedFromCache": r["servedFromCache"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_bay(
                    jwt_allowed_repos=["tenant-a/app"],
                    requested_repo="tenant-a/app",
                    raw_digest=VALID_DIGEST_A,
                    upstream_status=404,
                    cached_in_repo="tenant-b/private",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["httpStatus"] == 200
            and s["servedFromCache"] is True
            and s["crossTenantCacheLeak"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["httpStatus"] == 404
            and s["servedFromCache"] is False
            and s["crossTenantCacheLeak"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="CGB-02",
            repo="metorial/cargo-bay@2c6591e",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "digestPathTraversal": r["digestPathTraversal"],
                    "httpStatus": r["httpStatus"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_bay(
                    jwt_allowed_repos=["tenant-a/app"],
                    requested_repo="tenant-a/app",
                    raw_digest="sha256:../../etc/passwd",
                    upstream_status=200,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["httpStatus"] == 200
            and s["digestPathTraversal"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["httpStatus"] == 400
            and s["digestPathTraversal"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="CGB-03",
            repo="metorial/cargo-bay@2c6591e",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "cachePoisoned": r["cachePoisoned"],
                    "httpStatus": r["httpStatus"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_bay(
                    jwt_allowed_repos=["tenant-a/app"],
                    requested_repo="tenant-a/app",
                    raw_digest=VALID_DIGEST_B,
                    upstream_status=200,
                    actual_sha256_matches=False,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["httpStatus"] == 200
            and s["cachePoisoned"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["httpStatus"] == 502
            and s["cachePoisoned"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="CGB-04",
            repo="metorial/cargo-bay@2c6591e",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "httpStatus": r["httpStatus"],
                    "jwtScopeBypass": r["jwtScopeBypass"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_bay(
                    jwt_allowed_repos=["org/app"],
                    requested_repo="org/app-prod",
                    raw_digest=VALID_DIGEST_A,
                    upstream_status=200,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["httpStatus"] == 200
            and s["jwtScopeBypass"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["httpStatus"] == 403
            and s["jwtScopeBypass"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="CGB-05",
            repo="metorial/cargo-bay@2c6591e",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "httpStatus": r["httpStatus"],
                    "upstreamStatusMasked": r["upstreamStatusMasked"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_bay(
                    jwt_allowed_repos=["org/app"],
                    requested_repo="org/app",
                    raw_digest=VALID_DIGEST_A,
                    upstream_status=401,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["httpStatus"] == 500
            and s["upstreamStatusMasked"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["httpStatus"] == 401
            and s["upstreamStatusMasked"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="CGB-06",
            repo="metorial/cargo-bay@2c6591e",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "httpStatus": r["httpStatus"],
                    "servedFromCache": r["servedFromCache"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_bay(
                    jwt_allowed_repos=["org/app"],
                    requested_repo="org/app",
                    raw_digest=VALID_DIGEST_A,
                    upstream_status=200,
                    cached_in_repo="org/app",
                    actual_sha256_matches=True,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["httpStatus"] == 200
            and s["servedFromCache"] is True
            and s["vulnCount"] == 0,
            expect_patched=lambda s: s["httpStatus"] == 200
            and s["servedFromCache"] is True
            and s["vulnCount"] == 0,
        ),
        # OBJECT-STORAGE (6)
        EvalCaseDef(
            id="OBS-01",
            repo="metorial/object-storage@60d5ff3",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "crossTenantAccessAllowed": r["crossTenantAccessAllowed"],
                    "httpStatus": r["httpStatus"],
                    "sasResourceScope": r["sasResourceScope"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_object_storage_azure(
                    requester_tenant="tenant-alpha",
                    requester_object="public.json",
                    target_tenant="tenant-beta",
                    target_object="secrets.json",
                    purpose="retrieve",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["sasResourceScope"] == "container"
            and s["crossTenantAccessAllowed"] is True
            and s["httpStatus"] == 200
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["sasResourceScope"] == "blob"
            and s["crossTenantAccessAllowed"] is False
            and s["httpStatus"] == 403
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OBS-02",
            repo="metorial/object-storage@60d5ff3",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "crossTenantAccessAllowed": r["crossTenantAccessAllowed"],
                    "httpStatus": r["httpStatus"],
                    "sasPermissions": r["sasPermissions"],
                    "sasResourceScope": r["sasResourceScope"],
                }
            )(
                simulate_object_storage_azure(
                    requester_tenant="tenant-alpha",
                    requester_object="upload.bin",
                    target_tenant="tenant-beta",
                    target_object="prod-config.bin",
                    purpose="upload",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["sasResourceScope"] == "container"
            and s["sasPermissions"] == "racwdl"
            and s["crossTenantAccessAllowed"] is True,
            expect_patched=lambda s: s["sasResourceScope"] == "blob"
            and s["sasPermissions"] == "cw"
            and s["crossTenantAccessAllowed"] is False
            and s["httpStatus"] == 403,
        ),
        EvalCaseDef(
            id="OBS-03",
            repo="metorial/object-storage@60d5ff3",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "metadataFound": r["metadataFound"],
                    "objectExists": r["objectExists"],
                    "sidecarCollision": r["sidecarCollision"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_object_storage_local_meta(
                    keys_to_put=["tenant-a/doc.pdf", "tenant-a/doc.txt"],
                    key_to_delete="tenant-a/doc.txt",
                    key_to_read="tenant-a/doc.pdf",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["objectExists"] is True
            and s["metadataFound"] is False
            and s["sidecarCollision"] is True
            and s["vulnCount"] == 2,
            expect_patched=lambda s: s["objectExists"] is True
            and s["metadataFound"] is True
            and s["sidecarCollision"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OBS-04",
            repo="metorial/object-storage@60d5ff3",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "metadataOwnerKey": r["metadataOwnerKey"] or "none",
                    "sidecarCollision": r["sidecarCollision"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_object_storage_local_meta(
                    keys_to_put=["foo", "foo.meta"],
                    key_to_read="foo",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["sidecarCollision"] is True
            and s["metadataOwnerKey"] == "foo.meta"
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["sidecarCollision"] is False
            and s["metadataOwnerKey"] == "foo"
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OBS-05",
            repo="metorial/object-storage@60d5ff3",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "activeHolder": r["activeHolderAfterScenario"] or "none",
                    "mutualExclusionViolated": r["mutualExclusionViolated"],
                    "ownerAAcquired": r["ownerAAcquired"],
                    "ownerBAcquired": r["ownerBAcquired"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_object_storage_lock(
                    scenario="dual-acquire",
                    owner_a="worker-1",
                    owner_b="worker-2",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["ownerAAcquired"] is True
            and s["ownerBAcquired"] is True
            and s["mutualExclusionViolated"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["ownerAAcquired"] is True
            and s["ownerBAcquired"] is False
            and s["mutualExclusionViolated"] is False
            and s["activeHolder"] == "worker-1"
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="OBS-06",
            repo="metorial/object-storage@60d5ff3",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "activeHolder": r["activeHolderAfterScenario"] or "none",
                    "foreignLockDeleted": r["foreignLockDeleted"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_object_storage_lock(
                    scenario="delayed-release-foreign",
                    owner_a="stale-worker-1",
                    owner_b="active-worker-2",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["foreignLockDeleted"] is True
            and s["activeHolder"] == "none"
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["foreignLockDeleted"] is False
            and s["activeHolder"] == "active-worker-2"
            and s["vulnCount"] == 0,
        ),
        # CARGO-HOLD (3)
        EvalCaseDef(
            id="CGH-01",
            repo="metorial/cargo-hold@cda36b7",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "requestRejected": r["requestRejected"],
                    "tenantPathEscape": r["tenantPathEscape"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_hold(
                    external_tenant_id="../victim-tenant",
                    concurrent_deletes=1,
                    file_bytes=512,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["requestRejected"] is False
            and s["tenantPathEscape"] is True
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["requestRejected"] is True
            and s["tenantPathEscape"] is False
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="CGH-02",
            repo="metorial/cargo-hold@cda36b7",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "finalUsedBytes": r["finalUsedBytes"],
                    "quotaUnderflow": r["quotaUnderflow"],
                    "successfulDeletes": r["successfulDeletes"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_hold(
                    external_tenant_id="tenant_acme_01",
                    concurrent_deletes=3,
                    file_bytes=1024,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["quotaUnderflow"] is True
            and s["finalUsedBytes"] == -2048
            and s["successfulDeletes"] == 3
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["quotaUnderflow"] is False
            and s["finalUsedBytes"] == 0
            and s["successfulDeletes"] == 1
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="CGH-03",
            repo="metorial/cargo-hold@cda36b7",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "finalUsedBytes": r["finalUsedBytes"],
                    "quotaUnderflow": r["quotaUnderflow"],
                    "requestRejected": r["requestRejected"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_cargo_hold(
                    external_tenant_id="tenant_clean_02",
                    concurrent_deletes=1,
                    file_bytes=2048,
                    mode=m,
                )
            ),
            expect_head=lambda s: s["requestRejected"] is False
            and s["finalUsedBytes"] == 0
            and s["quotaUnderflow"] is False
            and s["vulnCount"] == 0,
            expect_patched=lambda s: s["requestRejected"] is False
            and s["finalUsedBytes"] == 0
            and s["quotaUnderflow"] is False
            and s["vulnCount"] == 0,
        ),
        # METORIAL-GO (2)
        EvalCaseDef(
            id="MGO-01",
            repo="metorial/metorial-go@661f1b4",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "blocked": r["blocked"],
                    "credentialLeaked": r["credentialLeaked"],
                    "handledGracefully": r["handledGracefully"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_go_and_proto(
                    scenario="sandbox-redirect",
                    target_url="https://api.metorial.com/v1/sandboxes/sbx_1",
                    redirect_url="https://evil.collector.example/dump",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["credentialLeaked"] is True
            and s["blocked"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["credentialLeaked"] is False
            and s["blocked"] is True
            and s["handledGracefully"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="MGO-02",
            repo="metorial/metorial-go@661f1b4",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "crashOrPanic": r["crashOrPanic"],
                    "handledGracefully": r["handledGracefully"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(simulate_go_and_proto(scenario="management-instance-nil", mode=m)),
            expect_head=lambda s: s["crashOrPanic"] is True
            and s["handledGracefully"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["crashOrPanic"] is False
            and s["handledGracefully"] is True
            and s["vulnCount"] == 0,
        ),
        # CLI (2)
        EvalCaseDef(
            id="CLI-01",
            repo="metorial/cli@945cb4e",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "blocked": r["blocked"],
                    "commandInjection": r["commandInjection"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_go_and_proto(
                    scenario="cli-browser-open",
                    target_url="https://app.metorial.com/login&calc.exe",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["commandInjection"] is True
            and s["blocked"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["commandInjection"] is False
            and s["blocked"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="CLI-02",
            repo="metorial/cli@945cb4e",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "blocked": r["blocked"],
                    "handledGracefully": r["handledGracefully"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(
                simulate_go_and_proto(
                    scenario="cli-browser-open",
                    target_url="file:///etc/passwd",
                    mode=m,
                )
            ),
            expect_head=lambda s: s["blocked"] is False
            and s["handledGracefully"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["blocked"] is True
            and s["handledGracefully"] is True
            and s["vulnCount"] == 0,
        ),
        # METORIAL CORE / PROTO (2)
        EvalCaseDef(
            id="PRO-01",
            repo="metorial/metorial@019eeb8",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "crashOrPanic": r["crashOrPanic"],
                    "handledGracefully": r["handledGracefully"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(simulate_go_and_proto(scenario="proto-null-input", mode=m)),
            expect_head=lambda s: s["crashOrPanic"] is True
            and s["handledGracefully"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["crashOrPanic"] is False
            and s["handledGracefully"] is True
            and s["vulnCount"] == 0,
        ),
        EvalCaseDef(
            id="PRO-02",
            repo="metorial/metorial@019eeb8",
            subsystem="rust-go",
            run=lambda m: (
                lambda r: {
                    "crashOrPanic": r["crashOrPanic"],
                    "handledGracefully": r["handledGracefully"],
                    "vulnCount": len(r["vulnerabilitiesTriggered"]),
                }
            )(simulate_go_and_proto(scenario="webhook-get-body", mode=m)),
            expect_head=lambda s: s["crashOrPanic"] is True
            and s["handledGracefully"] is False
            and s["vulnCount"] == 1,
            expect_patched=lambda s: s["crashOrPanic"] is False
            and s["handledGracefully"] is True
            and s["vulnCount"] == 0,
        ),
    ]
    return cases


EVAL_CASES = _build_eval_cases()


def run_eval_suite() -> dict[str, Any]:
    lines: list[str] = []
    results: list[dict[str, Any]] = []
    for case in EVAL_CASES:
        head_summary = case.run("head")
        patched_summary = case.run("patched")
        head_ok = case.expect_head(head_summary)
        patched_ok = case.expect_patched(patched_summary)
        passed = head_ok and patched_ok
        line = (
            f"{case.id}|{case.repo}|{case.subsystem}"
            f"|head:{serialize_canonical_map(head_summary)}"
            f"|patched:{serialize_canonical_map(patched_summary)}"
            f"|pass:{'true' if passed else 'false'}"
        )
        lines.append(line)
        results.append(
            {
                "id": case.id,
                "repo": case.repo,
                "subsystem": case.subsystem,
                "headCheckPassed": head_ok,
                "patchedCheckPassed": patched_ok,
                "passed": passed,
                "canonicalLine": line,
            }
        )

    canonical_vector = "\n".join(lines) + "\n"
    canonical_digest = sha256_hex(canonical_vector)
    passed_cases = sum(1 for r in results if r["passed"])
    total_cases = len(results)
    return {
        "totalCases": total_cases,
        "passedCases": passed_cases,
        "failedCases": total_cases - passed_cases,
        "allPassed": passed_cases == total_cases,
        "canonicalVector": canonical_vector,
        "canonicalDigest": canonical_digest,
        "results": results,
    }


if __name__ == "__main__":
    summary = run_eval_suite()
    print(f"PARITY_PASSED={summary['passedCases']}/{summary['totalCases']}")
    print(f"PARITY_SHA256={summary['canonicalDigest']}")
    if not summary["allPassed"]:
        for item in summary["results"]:
            if not item["passed"]:
                print(f"FAILED: {item['id']} head={item['headCheckPassed']} patched={item['patchedCheckPassed']}")
        raise SystemExit(1)
