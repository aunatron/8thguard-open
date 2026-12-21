import json

import httpx
import pytest
from eighthguard_networks import ERC3643_SELECTORS, ChainEvidence, inspect_erc3643

TOKEN = "0x" + "11" * 20
IDENTITY_REGISTRY = "0x" + "22" * 20
COMPLIANCE = "0x" + "33" * 20
ONCHAIN_ID = "0x" + "44" * 20
HOLDER = "0x" + "aa" * 20
ZERO_ADDR = "0x" + "00" * 20


def abi_word(value: int) -> str:
    return "0x" + f"{value:064x}"


def abi_address(addr: str) -> str:
    return "0x" + ("0" * 24) + addr[2:].lower()


BLOCK_NUMBER = "0x1234"
BLOCK_HASH_HEX = "0x" + "cd" * 32


def block_reply(call):
    """Standard pinned-block answers (P1-15). Returns None when the call is not a block lookup."""
    if call["method"] == "eth_blockNumber":
        return BLOCK_NUMBER
    if call["method"] == "eth_getBlockByNumber":
        return {"number": call["params"][0], "hash": BLOCK_HASH_HEX}
    return None


async def run_inspect(network, token, handler, holder=None, calls=None):
    def transport_handler(request):
        call = json.loads(request.content)
        if calls is not None:
            calls.append(call)
        outcome = handler(call)
        if isinstance(outcome, dict) and "error" in outcome and block_reply(call) is not None:
            outcome = block_reply(call)
        if isinstance(outcome, httpx.Response):
            return outcome
        if isinstance(outcome, dict) and "error" in outcome:
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": 1, "error": outcome["error"]}
            )
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": 1, "result": outcome}
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(transport_handler)
    ) as client:
        return await inspect_erc3643(
            ChainEvidence(client), network, token, holder_address=holder
        )


def healthy_erc3643_handler(chain_id_hex: str):
    def handle(call):
        method = call["method"]
        if method == "eth_chainId":
            return chain_id_hex
        if method == "eth_getCode":
            return "0x60806040"
        if method == "eth_call":
            tx = call["params"][0]
            to = tx["to"].lower()
            data = tx["data"].lower()
            if to == TOKEN:
                if data == ERC3643_SELECTORS["paused"]:
                    return abi_word(0)
                if data == ERC3643_SELECTORS["identityRegistry"]:
                    return abi_address(IDENTITY_REGISTRY)
                if data == ERC3643_SELECTORS["compliance"]:
                    return abi_address(COMPLIANCE)
                if data == ERC3643_SELECTORS["onchainID"]:
                    return abi_address(ONCHAIN_ID)
                if data.startswith(ERC3643_SELECTORS["isFrozen"]):
                    return abi_word(0)
                if data.startswith(ERC3643_SELECTORS["getFrozenTokens"]):
                    return abi_word(0)
            if to == IDENTITY_REGISTRY and data.startswith(
                ERC3643_SELECTORS["isVerified"]
            ):
                return abi_word(1)
        return {"error": {"code": 3, "message": "execution reverted"}}

    return handle


@pytest.mark.parametrize(
    "network,chain_hex",
    [("base-mainnet", "0x2105"), ("celo-mainnet", "0xa4ec"), ("xdc-mainnet", "0x32")],
)
async def test_healthy_erc3643_token_and_verified_holder(network, chain_hex):
    res = await run_inspect(
        network, TOKEN, healthy_erc3643_handler(chain_hex), holder=HOLDER
    )
    assert res["status"] == "observed"
    assert res["erc3643_detected"] is True
    assert res["controls"] == {
        "paused": False,
        "identity_registry": IDENTITY_REGISTRY,
        "compliance_module": COMPLIANCE,
        "onchain_id": ONCHAIN_ID,
    }
    assert res["holder_checks"] == {
        "address": HOLDER,
        "is_frozen": False,
        "frozen_tokens_base_units": "0",
        "identity_verified": True,
    }
    assert res["risk_indicators"] == []
    assert res["unknowns"] == []
    assert len(res["limitations"]) >= 2


async def test_paused_frozen_and_unverified_holder_flags_all_indicators():
    base = healthy_erc3643_handler("0x2105")

    def handle(call):
        if call["method"] == "eth_call":
            to = call["params"][0]["to"].lower()
            data = call["params"][0]["data"].lower()
            if to == TOKEN and data == ERC3643_SELECTORS["paused"]:
                return abi_word(1)
            if to == TOKEN and data.startswith(ERC3643_SELECTORS["isFrozen"]):
                return abi_word(1)
            if to == TOKEN and data.startswith(ERC3643_SELECTORS["getFrozenTokens"]):
                return abi_word(500_000)
            if to == IDENTITY_REGISTRY and data.startswith(
                ERC3643_SELECTORS["isVerified"]
            ):
                return abi_word(0)
        return base(call)

    res = await run_inspect("base-mainnet", TOKEN, handle, holder=HOLDER)
    assert res["status"] == "observed"
    assert res["controls"]["paused"] is True
    assert res["holder_checks"]["is_frozen"] is True
    assert res["holder_checks"]["frozen_tokens_base_units"] == "500000"
    assert res["holder_checks"]["identity_verified"] is False
    assert set(res["risk_indicators"]) == {
        "token_paused",
        "holder_frozen",
        "partial_tokens_frozen",
        "holder_not_verified_in_identity_registry",
    }


async def test_plain_erc20_reverts_preserve_explicit_unknowns_without_false_rwa_indicators():
    def handle(call):
        if call["method"] == "eth_chainId":
            return "0x2105"
        if call["method"] == "eth_getCode":
            return "0x60806040"
        return {"error": {"code": 3, "message": "execution reverted"}}

    res = await run_inspect("base-mainnet", TOKEN, handle, holder=HOLDER)
    assert res["status"] == "partial_or_non_erc3643"
    assert res["erc3643_detected"] is False
    assert res["call_diagnostics"]["identity_registry"] == "execution_revert"
    assert res["call_diagnostics"]["compliance_module"] == "execution_revert"
    assert "identity_registry_unavailable" in res["unknowns"]
    assert "identity_registry_execution_revert" in res["unknowns"]
    assert "compliance_module_execution_revert" in res["unknowns"]
    assert "holder_eligibility_unknown_no_identity_registry" in res["unknowns"]
    assert "missing_erc3643_identity_registry" not in res["risk_indicators"]
    assert "missing_erc3643_compliance_module" not in res["risk_indicators"]


async def test_partial_rwa_and_zero_address_controls_report_accurate_indicators():
    base = healthy_erc3643_handler("0x2105")

    def partial_rwa(call):
        if call["method"] == "eth_call" and call["params"][0]["data"].lower() == ERC3643_SELECTORS["compliance"]:
            return {"error": {"code": 3, "message": "execution reverted"}}
        return base(call)

    res_partial = await run_inspect("base-mainnet", TOKEN, partial_rwa)
    assert res_partial["erc3643_detected"] is False
    assert "missing_erc3643_compliance_module" in res_partial["risk_indicators"]
    assert "missing_erc3643_identity_registry" not in res_partial["risk_indicators"]

    def zero_addr_rwa(call):
        if call["method"] == "eth_call":
            sel = call["params"][0]["data"].lower()
            if sel in {ERC3643_SELECTORS["identityRegistry"], ERC3643_SELECTORS["compliance"]}:
                return abi_address(ZERO_ADDR)
        return base(call)

    res_zero = await run_inspect("base-mainnet", TOKEN, zero_addr_rwa)
    assert res_zero["erc3643_detected"] is False
    assert res_zero["controls"]["identity_registry"] == ZERO_ADDR
    assert "zero_address_identity_registry" in res_zero["risk_indicators"]
    assert "zero_address_compliance_module" in res_zero["risk_indicators"]


@pytest.mark.parametrize(
    "failure_case",
    [
        "http_503",
        "http_429",
        "timeout",
        "rpc_limit_32005",
        "rpc_internal_32603",
        "invalid_json",
        "wrong_rpc_id",
        "unsupported_method_32601",
    ],
)
async def test_provider_and_protocol_failures_never_fabricate_missing_rwa_controls(failure_case):
    def transport(request: httpx.Request) -> httpx.Response:
        call = json.loads(request.content)
        if call["method"] == "eth_chainId":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x2105"})
        if block_reply(call) is not None:
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": block_reply(call)})
        if call["method"] == "eth_getCode":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x60806040"})
        if failure_case == "http_503":
            return httpx.Response(503)
        if failure_case == "http_429":
            return httpx.Response(429)
        if failure_case == "timeout":
            raise httpx.ReadTimeout("rpc timed out", request=request)
        if failure_case == "rpc_limit_32005":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32005, "message": "limit exceeded"}})
        if failure_case == "rpc_internal_32603":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "internal error"}})
        if failure_case == "invalid_json":
            return httpx.Response(200, content=b"<html>gateway error</html>")
        if failure_case == "wrong_rpc_id":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 99, "result": abi_address(IDENTITY_REGISTRY)})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "method not found"}})

    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
        res = await inspect_erc3643(ChainEvidence(client), "base-mainnet", TOKEN, holder_address=HOLDER)
    assert res["status"] == "unknown"
    assert res["erc3643_detected"] is False
    assert "identity_registry_unavailable" in res["unknowns"]
    assert "compliance_module_unavailable" in res["unknowns"]
    assert "missing_erc3643_identity_registry" not in res["risk_indicators"]
    assert "missing_erc3643_compliance_module" not in res["risk_indicators"]


async def test_wrong_chain_id_and_non_contract_fail_safely():
    wrong_chain = await run_inspect(
        "base-mainnet", TOKEN, healthy_erc3643_handler("0x1"), holder=HOLDER
    )
    assert wrong_chain["status"] == "unknown"
    assert "rpc_chain_id_mismatch" in wrong_chain["risk_indicators"]
    assert "network_identity_unverified" in wrong_chain["unknowns"]

    def eoa_handler(call):
        if call["method"] == "eth_chainId":
            return "0x2105"
        if block_reply(call) is not None:
            return block_reply(call)
        if call["method"] == "eth_getCode":
            return "0x"
        pytest.fail("should not invoke eth_call on an EOA")

    eoa = await run_inspect("base-mainnet", TOKEN, eoa_handler, holder=HOLDER)
    assert eoa["status"] == "not_a_contract"
    assert "target_has_no_contract_bytecode" in eoa["risk_indicators"]


async def test_dirty_abi_words_become_unknown_not_false():
    base = healthy_erc3643_handler("0x2105")

    def handle(call):
        if call["method"] == "eth_call":
            data = call["params"][0]["data"].lower()
            if data == ERC3643_SELECTORS["paused"]:
                return abi_word(2)
            if data == ERC3643_SELECTORS["identityRegistry"]:
                return "0x" + "ff" * 32
        return base(call)

    res = await run_inspect("base-mainnet", TOKEN, handle, holder=HOLDER)
    assert res["controls"]["paused"] is None
    assert res["controls"]["identity_registry"] is None
    assert res["call_diagnostics"]["paused"] == "malformed_abi"
    assert res["call_diagnostics"]["identity_registry"] == "malformed_abi"
    assert "paused_unavailable" in res["unknowns"]
    assert "identity_registry_unavailable" in res["unknowns"]
    assert res["erc3643_detected"] is False


# P1-15 (third pass): one pinned observation block and strict null/malformed handling.

MISSING = {"missing_erc3643_identity_registry", "missing_erc3643_compliance_module"}


def with_overrides(overrides):
    base = healthy_erc3643_handler("0x2105")

    def handle(call):
        if call["method"] == "eth_call":
            data = call["params"][0]["data"].lower()
            to = call["params"][0]["to"].lower()
            for key, value in overrides.items():
                if len(key) == 2 and to == key[0] and data.startswith(key[1]):
                    return value
        if call["method"] == "eth_getCode" and ("code",) in overrides:
            return overrides[("code",)]
        return base(call)

    return handle


async def test_rwa2_001_and_002_every_call_pinned_to_one_resolved_block():
    calls = []
    heads = iter(["0x1234", "0x1300", "0x1400", "0x1500"])

    base = healthy_erc3643_handler("0x2105")

    def moving_head(call):
        if call["method"] == "eth_blockNumber":
            return next(heads)
        return base(call)

    res = await run_inspect("base-mainnet", TOKEN, moving_head, holder=HOLDER, calls=calls)
    assert res["status"] == "observed"
    assert res["observation_block"] == {"number": 0x1234, "hash": BLOCK_HASH_HEX}
    assert [c["method"] for c in calls].count("eth_blockNumber") == 1
    pinned = [c for c in calls if c["method"] in {"eth_getCode", "eth_call"}]
    assert len(pinned) >= 8
    assert {c["params"][-1] for c in pinned} == {"0x1234"}
    assert not any("latest" in json.dumps(c["params"]) for c in calls)


async def test_rwa2_003_block_resolution_failure_is_unknown():
    base = healthy_erc3643_handler("0x2105")

    def no_head(call):
        if call["method"] == "eth_blockNumber":
            return httpx.Response(503)
        return base(call)

    res = await run_inspect("base-mainnet", TOKEN, no_head, holder=HOLDER)
    assert res["status"] == "unknown" and res["risk_indicators"] == []
    assert res["unknowns"] == ["observation_block_unresolved"] and res["controls"] == {}


@pytest.mark.parametrize("code", [None, 7, "0x0", "0xzz", "0x123"])
async def test_rwa2_004_malformed_or_null_bytecode_is_unknown(code):
    res = await run_inspect("base-mainnet", TOKEN, with_overrides({("code",): code}))
    assert res["status"] == "unknown" and res["unknowns"] == ["contract_bytecode_unverified"]
    assert "target_has_no_contract_bytecode" not in res["risk_indicators"]


async def test_rwa2_005_006_empty_versus_present_bytecode():
    empty = await run_inspect("base-mainnet", TOKEN, with_overrides({("code",): "0x"}))
    assert empty["status"] == "not_a_contract"
    present = await run_inspect("base-mainnet", TOKEN, with_overrides({("code",): "0x00"}))
    assert present["status"] == "observed" and present["erc3643_detected"] is True


async def test_rwa2_007_008_null_pointer_results_are_unknown_not_missing():
    ir_null = await run_inspect("base-mainnet", TOKEN, with_overrides({(TOKEN, ERC3643_SELECTORS["identityRegistry"]): None}))
    assert ir_null["call_diagnostics"]["identity_registry"] == "null_result"
    assert not (MISSING & set(ir_null["risk_indicators"])) and "identity_registry_unavailable" in ir_null["unknowns"]
    comp_null = await run_inspect("base-mainnet", TOKEN, with_overrides({(TOKEN, ERC3643_SELECTORS["compliance"]): None}))
    assert comp_null["call_diagnostics"]["compliance_module"] == "null_result"
    assert not (MISSING & set(comp_null["risk_indicators"])) and "compliance_module_unavailable" in comp_null["unknowns"]


async def test_rwa2_009_010_011_malformed_zero_and_revert_are_distinct():
    malformed = await run_inspect("base-mainnet", TOKEN, with_overrides({(TOKEN, ERC3643_SELECTORS["compliance"]): "0x" + "1" * 64}))
    assert malformed["call_diagnostics"]["compliance_module"] == "malformed_abi" and not (MISSING & set(malformed["risk_indicators"]))
    short = await run_inspect("base-mainnet", TOKEN, with_overrides({(TOKEN, ERC3643_SELECTORS["identityRegistry"]): "0x" + "0" * 40}))
    assert short["call_diagnostics"]["identity_registry"] == "malformed_abi" and not (MISSING & set(short["risk_indicators"]))
    zero = await run_inspect("base-mainnet", TOKEN, with_overrides({(TOKEN, ERC3643_SELECTORS["compliance"]): abi_address(ZERO_ADDR)}))
    assert zero["call_diagnostics"]["compliance_module"] == "zero_address"
    assert "zero_address_compliance_module" in zero["risk_indicators"] and "compliance_module_unavailable" not in zero["unknowns"]
    revert = await run_inspect("base-mainnet", TOKEN, with_overrides(
        {(TOKEN, ERC3643_SELECTORS["compliance"]): {"error": {"code": 3, "message": "execution reverted"}}}))
    assert revert["call_diagnostics"]["compliance_module"] == "execution_revert"
    assert "missing_erc3643_compliance_module" in revert["risk_indicators"]  # documented interface-absence semantics
    assert revert["erc3643_detected"] is False


async def test_rwa2_013_holder_probes_at_pinned_block():
    calls = []
    res = await run_inspect("base-mainnet", TOKEN, with_overrides({
        (TOKEN, ERC3643_SELECTORS["isFrozen"]): abi_word(1),
        (TOKEN, ERC3643_SELECTORS["getFrozenTokens"]): abi_word(25),
        (IDENTITY_REGISTRY, ERC3643_SELECTORS["isVerified"]): abi_word(0),
    }), holder=HOLDER, calls=calls)
    assert res["holder_checks"] == {"address": HOLDER, "is_frozen": True, "frozen_tokens_base_units": "25", "identity_verified": False}
    assert {"holder_frozen", "partial_tokens_frozen", "holder_not_verified_in_identity_registry"} <= set(res["risk_indicators"])
    holder_calls = [c for c in calls if c["method"] == "eth_call" and HOLDER[2:] in c["params"][0]["data"].lower()]
    assert len(holder_calls) == 3 and {c["params"][1] for c in holder_calls} == {BLOCK_NUMBER}


async def test_rwa2_014_holder_eligibility_failure_is_partial():
    res = await run_inspect("base-mainnet", TOKEN, with_overrides({
        (IDENTITY_REGISTRY, ERC3643_SELECTORS["isVerified"]): httpx.Response(429),
    }), holder=HOLDER)
    assert res["holder_checks"]["identity_verified"] is None
    assert "holder_eligibility_unavailable" in res["unknowns"] and res["status"] == "partial_or_non_erc3643"
    assert "holder_not_verified_in_identity_registry" not in res["risk_indicators"]


async def test_rwa2_header_hash_unverified_is_disclosed():
    base = healthy_erc3643_handler("0x2105")

    def bad_header(call):
        if call["method"] == "eth_getBlockByNumber":
            return {"number": "0x9999", "hash": BLOCK_HASH_HEX}
        return base(call)

    res = await run_inspect("base-mainnet", TOKEN, bad_header)
    assert res["observation_block"] == {"number": 0x1234, "hash": None}
    assert "observation_block_hash_unverified" in res["unknowns"] and res["status"] == "partial_or_non_erc3643"


@pytest.mark.parametrize("selector,field", [("compliance", "compliance_module"), ("identityRegistry", "identity_registry")])
@pytest.mark.parametrize("raw,reason", [
    ("0x0", "malformed_abi"), ("", "malformed_abi"),
    ({"error": {"code": -32603, "message": "VM execution error: provider backend unavailable"}}, "rpc_server_error"),
])
async def test_malformed_or_ambiguous_responses_cannot_establish_a_missing_pointer(selector, field, raw, reason):
    result = await run_inspect("base-mainnet", TOKEN, with_overrides({(TOKEN, ERC3643_SELECTORS[selector]): raw}))
    assert result["call_diagnostics"][field] == reason
    assert not any(r.startswith("missing_erc3643_") for r in result["risk_indicators"])
