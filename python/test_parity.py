"""Pytest suite verifying Metorial Gate X-Ray Python parity against TypeScript."""

from __future__ import annotations

import hashlib

from gate_xray_parity import (
    EVAL_CASES,
    VALID_DIGEST_A,
    run_eval_suite,
    sha256_hex,
    simulate_cargo_bay,
    simulate_cargo_hold,
    simulate_classify_request,
    simulate_destination_lifecycle,
    simulate_go_and_proto,
    simulate_grpc_stream_chaos,
    simulate_mtls_stream,
    simulate_object_storage_azure,
    simulate_object_storage_local_meta,
    simulate_object_storage_lock,
    simulate_parent_adapter,
    simulate_post_sse_exchange,
    simulate_request_auth_and_cors,
    simulate_sse_chunks,
    simulate_state_machine,
    simulate_vault_pki_timeline,
    simulate_webhook_delivery,
)

EXPECTED_PARITY_SHA256 = (
    "c7ac3f0bb0db4c5ac87daaeffd89bc4b0098338b394c1f0aef7b47ab853a743d"
)


def test_sha256_standard_vectors() -> None:
    assert sha256_hex("") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert sha256_hex("abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert sha256_hex(
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    ) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    utf8_sample = "metorial-gate-xray:café-✓"
    assert sha256_hex(utf8_sample) == hashlib.sha256(utf8_sample.encode("utf-8")).hexdigest()


def test_engine_head_reproduction_and_patched_fixes() -> None:
    # Outpost
    assert (
        simulate_classify_request(
            method="POST",
            path="/connect/mcp",
            authorization="Bearer tok",
            raw_body='[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]',
            mode="head",
        )["classification"]
        == "passthrough"
    )
    assert (
        simulate_classify_request(
            method="POST",
            path="/connect/mcp",
            authorization="Bearer tok",
            raw_body='[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]',
            mode="patched",
        )["blockedStatus"]
        == 400
    )
    assert (
        simulate_sse_chunks(
            ["event: message\r", '\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\r\n\r\n'],
            "head",
        )["spuriousSplitDetected"]
        is True
    )
    assert (
        simulate_sse_chunks(
            ["event: message\r", '\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\r\n\r\n'],
            "patched",
        )["spuriousSplitDetected"]
        is False
    )
    assert (
        simulate_post_sse_exchange(
            client_request_id=1,
            upstream_content_type="text/event-stream",
            upstream_http_status=200,
            events=[{"id": 1, "method": "sampling/createMessage"}, {"id": 1, "result": {}}],
            mode="head",
        )["matchedFrameKind"]
        == "server_request_hijack"
    )
    assert (
        simulate_parent_adapter(
            route="manifest",
            param1="..%2F..%2Fadmin",
            authenticated=False,
            upstream_endpoint="https://parent.internal",
            base_path="/v1/outpost",
            mode="patched",
        )["status"]
        == 401
    )
    assert (
        simulate_request_auth_and_cors(
            requested_service="admin",
            granted_services=[],
            signed_host="a.internal",
            actual_host="b.internal",
            forwarded_host="a.internal",
            child_access_empty=True,
            mode="patched",
        )["accessGranted"]
        is False
    )

    # Cosmos
    assert (
        simulate_mtls_stream(
            tls_enabled=True,
            has_client_cert=False,
            claimed_hostname="node-1",
            target_node="node-1",
            env_secrets={"K": "V"},
            mode="head",
        )["streamHijacked"]
        is True
    )
    assert (
        simulate_vault_pki_timeline(
            cert_ttl_hours=24,
            renew_before_hours=4,
            tick_interval_hours=1,
            max_hours=48,
            mode="patched",
        )["outageHours"]
        == 0
    )
    assert (
        simulate_grpc_stream_chaos(
            concurrent_deployments=3,
            reconnect_overlap=True,
            heartbeat_interval_sec=30,
            mode="patched",
        )["downtimeUntilHeartbeatSec"]
        == 0
    )

    # Signal
    assert (
        simulate_destination_lifecycle(
            initial_url="https://hooks.example.com/v1",
            initial_method="PUT",
            soft_deleted=True,
            mode="patched",
        )["deliveryAttempted"]
        is False
    )
    assert (
        simulate_webhook_delivery(
            url="https://hooks.example.com/v1",
            custom_headers={"Metorial-Signature": "forged"},
            computed_signature="real",
            mode="patched",
        )["finalSignatureSent"]
        == "real"
    )
    assert (
        simulate_state_machine(
            destination_count=3,
            queue_redeliveries=2,
            failure_code="",
            failure_message="",
            single_attempt_success=True,
            mode="patched",
        )["payloadPrematurelyCleared"]
        is False
    )

    # Rust / Go / CLI / Proto
    assert (
        simulate_cargo_bay(
            jwt_allowed_repos=["a/r"],
            requested_repo="a/r",
            raw_digest=VALID_DIGEST_A,
            upstream_status=404,
            cached_in_repo="b/r",
            mode="patched",
        )["httpStatus"]
        == 404
    )
    assert (
        simulate_object_storage_azure(
            requester_tenant="t1",
            requester_object="o1",
            target_tenant="t2",
            target_object="o2",
            purpose="retrieve",
            mode="patched",
        )["httpStatus"]
        == 403
    )
    assert (
        simulate_object_storage_local_meta(
            keys_to_put=["k"],
            key_to_delete="k",
            key_to_read="k",
            mode="patched",
        )["metadataFound"]
        is False
    )
    assert (
        simulate_object_storage_lock(
            scenario="dual-acquire",
            owner_a="a",
            owner_b="b",
            mode="patched",
        )["mutualExclusionViolated"]
        is False
    )
    assert (
        simulate_cargo_hold(
            external_tenant_id="../evil",
            concurrent_deletes=2,
            file_bytes=512,
            mode="patched",
        )["requestRejected"]
        is True
    )
    assert (
        simulate_go_and_proto(
            scenario="cli-browser-open",
            target_url="https://metorial.com&calc",
            mode="patched",
        )["blocked"]
        is True
    )


def test_60_case_parity_suite_and_pinned_sha256() -> None:
    assert len(EVAL_CASES) == 60
    summary = run_eval_suite()
    assert summary["totalCases"] == 60
    assert summary["passedCases"] == 60
    assert summary["failedCases"] == 0
    assert summary["allPassed"] is True

    repos = {item["repo"] for item in summary["results"]}
    assert len(repos) == 9
    assert summary["canonicalDigest"] == EXPECTED_PARITY_SHA256
