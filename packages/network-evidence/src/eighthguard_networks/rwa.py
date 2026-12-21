"""Bounded, read-only ERC-3643 (T-REX) RWA preflight observations.

Strictly read-only via eth_chainId, eth_getCode, and eth_call. Never holds keys,
signs transactions, or asserts legal title, asset backing, or regulatory licensing.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

import httpx

from .evidence import NETWORKS, ChainEvidence, ObservationError, evm_address, quantity
from .models import Network

ERC3643_SELECTORS: dict[str, str] = {
    "paused": "0x5c975abb",
    "identityRegistry": "0x134e18f4",
    "compliance": "0x6290865d",
    "onchainID": "0x3cc6f97b",
    "isFrozen": "0xe58378bb",
    "getFrozenTokens": "0x061b6c30",
    "isVerified": "0xb9209e33",
}

ZERO_ADDRESS = "0x" + ("0" * 40)

PROVIDER_FAILURE_CODES = frozenset(
    {
        "timeout",
        "transport_error",
        "http_rate_limited",
        "http_status_error",
        "response_too_large",
        "invalid_json",
        "protocol_mismatch",
        "unsupported_method",
        "rpc_rate_limited",
        "rpc_server_error",
        "null_result",
    }
)
VALID_BYTECODE = re.compile(r"0x(?:[0-9a-fA-F]{2})*")
BLOCK_HASH = re.compile(r"0x[0-9a-fA-F]{64}")


def _encode_address_call(selector: str, addr: str) -> str:
    clean = evm_address(addr)[2:]
    return f"{selector}{'0' * 24}{clean}"


def _classify_abi_bool(state: str, raw: Any) -> tuple[str, bool | None]:
    if state != "ok":
        return state, None
    if not isinstance(raw, str):
        return "malformed_abi", None
    if not re.fullmatch(r"0x0{63}[01]", raw):
        return "malformed_abi", None
    return "valid_bool", raw.endswith("1")


def _classify_abi_address(state: str, raw: Any) -> tuple[str, str | None]:
    if state != "ok":
        return state, None
    if not isinstance(raw, str):
        return "malformed_abi", None
    if not re.fullmatch(r"0x0{24}[0-9a-fA-F]{40}", raw):
        return "malformed_abi", None
    addr = "0x" + raw[-40:].lower()
    if addr == ZERO_ADDRESS:
        return "zero_address", ZERO_ADDRESS
    return "nonzero_address", addr


def _classify_abi_uint256_str(state: str, raw: Any) -> tuple[str, str | None]:
    if state != "ok":
        return state, None
    if not isinstance(raw, str):
        return "malformed_abi", None
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", raw):
        return "malformed_abi", None
    return "valid_uint256", str(int(raw, 16))


async def _safe_eth_call(
    evidence: ChainEvidence, network: Network, target: str, data: str, block_tag: str
) -> tuple[str, Any]:
    try:
        res = await evidence.rpc(
            network, "eth_call", [{"to": target, "data": data}, block_tag]
        )
        if res is None:
            # JSON null is a provider anomaly, never evidence that an interface is absent.
            return "null_result", None
        if not isinstance(res, str):
            return "malformed_abi", None
        if res == "0x":
            return "empty_abi", res
        return "ok", res
    except (httpx.TimeoutException, TimeoutError):
        return "timeout", None
    except httpx.HTTPError:
        return "transport_error", None
    except ObservationError as exc:
        if exc.code in PROVIDER_FAILURE_CODES:
            return exc.code, None
        if exc.code == "execution_revert":
            return "execution_revert", None
        return "rpc_server_error", None
    except (ValueError, TypeError):
        return "malformed_abi", None


async def inspect_erc3643(
    evidence: ChainEvidence,
    network: Network,
    token_address: str,
    holder_address: str | None = None,
) -> dict[str, Any]:
    """Inspect read-only ERC-3643 control and eligibility indicators on an EVM network."""
    if network not in NETWORKS or not isinstance(NETWORKS[network][1], int):
        raise ValueError("ERC-3643 inspection requires a configured EVM network")
    token = evm_address(token_address)
    holder = evm_address(holder_address) if holder_address is not None else None
    expected_chain_id = NETWORKS[network][1]
    checked_at = datetime.now(UTC).isoformat()

    base_limitations = [
        "Onchain ERC-3643 selectors do not establish off-chain issuer solvency, legal title, custody backing, or regulatory licensing.",
        "Read-only snapshot pinned to one observed block number; token permissions and identity registries may change after that block.",
        "Calls are pinned by block number. A chain reorganisation at that height during the inspection is not detected.",
    ]
    observation_block: dict[str, Any] = {"number": None, "hash": None}

    def early(status: str, unknowns: list[str], risk: list[str] | None = None) -> dict[str, Any]:
        return {
            "schema": "erc3643-preflight.1",
            "network": network,
            "network_identity": str(expected_chain_id),
            "token": token,
            "holder": holder,
            "checked_at": checked_at,
            "observation_block": dict(observation_block),
            "status": status,
            "erc3643_detected": False,
            "controls": {},
            "call_diagnostics": {},
            "holder_checks": {},
            "risk_indicators": risk or [],
            "unknowns": unknowns,
            "limitations": base_limitations,
        }

    try:
        actual_chain_hex = await evidence.rpc(network, "eth_chainId", [])
        actual_chain_id = quantity(actual_chain_hex)
    except (ObservationError, httpx.HTTPError, ValueError, TypeError, TimeoutError):
        return early("unknown", ["network_identity_unverified"])

    if actual_chain_id != expected_chain_id:
        return early("unknown", ["network_identity_unverified"], ["rpc_chain_id_mismatch"])

    # Resolve one observation block and pin every subsequent call to it, so the snapshot never mixes heads.
    try:
        block_number = quantity(await evidence.rpc(network, "eth_blockNumber", []))
        if block_number < 0:
            raise ValueError("negative block number")
    except (ObservationError, httpx.HTTPError, ValueError, TypeError, TimeoutError):
        return early("unknown", ["observation_block_unresolved"])
    block_tag = hex(block_number)
    observation_block["number"] = block_number
    try:
        header = await evidence.rpc(network, "eth_getBlockByNumber", [block_tag, False])
        if (
            isinstance(header, dict)
            and isinstance(header.get("hash"), str)
            and BLOCK_HASH.fullmatch(header["hash"])
            and quantity(header.get("number")) == block_number
        ):
            observation_block["hash"] = header["hash"].lower()
    except (ObservationError, httpx.HTTPError, ValueError, TypeError, TimeoutError):
        pass
    header_unverified = observation_block["hash"] is None

    try:
        code = await evidence.rpc(network, "eth_getCode", [token, block_tag])
    except (ObservationError, httpx.HTTPError, ValueError, TypeError, TimeoutError):
        return early("unknown", ["contract_bytecode_unverified"])

    if not isinstance(code, str) or not VALID_BYTECODE.fullmatch(code):
        # JSON null, non-strings, odd-length or non-hex results are unknown, never "not a contract".
        return early("unknown", ["contract_bytecode_unverified"])
    if code == "0x":
        return early("not_a_contract", [], ["target_has_no_contract_bytecode"])

    unknowns: list[str] = ["observation_block_hash_unverified"] if header_unverified else []
    risk_indicators: list[str] = []
    diagnostics: dict[str, str] = {}

    st_paused, raw_paused = await _safe_eth_call(
        evidence, network, token, ERC3643_SELECTORS["paused"], block_tag
    )
    diag_paused, paused = _classify_abi_bool(st_paused, raw_paused)
    diagnostics["paused"] = diag_paused
    if paused is None:
        unknowns.append("paused_unavailable")
    elif paused:
        risk_indicators.append("token_paused")

    st_ir, raw_ir = await _safe_eth_call(
        evidence, network, token, ERC3643_SELECTORS["identityRegistry"], block_tag
    )
    diag_ir, identity_registry = _classify_abi_address(st_ir, raw_ir)
    diagnostics["identity_registry"] = diag_ir
    if identity_registry is None:
        unknowns.append("identity_registry_unavailable")
        unknowns.append(f"identity_registry_{diag_ir}")
    elif identity_registry == ZERO_ADDRESS:
        risk_indicators.append("zero_address_identity_registry")

    st_comp, raw_comp = await _safe_eth_call(
        evidence, network, token, ERC3643_SELECTORS["compliance"], block_tag
    )
    diag_comp, compliance = _classify_abi_address(st_comp, raw_comp)
    diagnostics["compliance_module"] = diag_comp
    if compliance is None:
        unknowns.append("compliance_module_unavailable")
        unknowns.append(f"compliance_module_{diag_comp}")
    elif compliance == ZERO_ADDRESS:
        risk_indicators.append("zero_address_compliance_module")

    st_oid, raw_oid = await _safe_eth_call(
        evidence, network, token, ERC3643_SELECTORS["onchainID"], block_tag
    )
    diag_oid, onchain_id = _classify_abi_address(st_oid, raw_oid)
    diagnostics["onchain_id"] = diag_oid
    if onchain_id is None:
        unknowns.append("onchain_id_unavailable")

    # Only emit missing_erc3643_* when at least one ERC-3643 pointer exists while its twin
    # control is absent (reverted or empty ABI). Never fabricate missing-control indicators
    # from provider failures or from a generic revert across a non-ERC-3643 contract.
    has_any_rwa_surface = (
        identity_registry is not None
        or compliance is not None
        or (onchain_id is not None and onchain_id != ZERO_ADDRESS)
    )
    if (
        has_any_rwa_surface
        and identity_registry is None
        and diag_ir in {"execution_revert", "empty_abi"}
    ):
        risk_indicators.append("missing_erc3643_identity_registry")
    if (
        has_any_rwa_surface
        and compliance is None
        and diag_comp in {"execution_revert", "empty_abi"}
    ):
        risk_indicators.append("missing_erc3643_compliance_module")

    controls = {
        "paused": paused,
        "identity_registry": identity_registry,
        "compliance_module": compliance,
        "onchain_id": onchain_id,
    }

    erc3643_detected = (
        identity_registry is not None
        and identity_registry != ZERO_ADDRESS
        and compliance is not None
        and compliance != ZERO_ADDRESS
    )

    holder_checks: dict[str, Any] = {}
    if holder is not None:
        st_frozen, raw_frozen = await _safe_eth_call(
            evidence,
            network,
            token,
            _encode_address_call(ERC3643_SELECTORS["isFrozen"], holder),
            block_tag,
        )
        diag_frozen, holder_frozen = _classify_abi_bool(st_frozen, raw_frozen)
        diagnostics["holder_is_frozen"] = diag_frozen
        if holder_frozen is None:
            unknowns.append("holder_freeze_status_unavailable")
        elif holder_frozen:
            risk_indicators.append("holder_frozen")

        st_ftok, raw_ftok = await _safe_eth_call(
            evidence,
            network,
            token,
            _encode_address_call(ERC3643_SELECTORS["getFrozenTokens"], holder),
            block_tag,
        )
        diag_ftok, frozen_tokens = _classify_abi_uint256_str(st_ftok, raw_ftok)
        diagnostics["holder_frozen_tokens"] = diag_ftok
        if frozen_tokens is None:
            unknowns.append("holder_frozen_tokens_unavailable")
        elif int(frozen_tokens) > 0:
            risk_indicators.append("partial_tokens_frozen")

        holder_verified: bool | None = None
        if identity_registry and identity_registry != ZERO_ADDRESS:
            st_ver, raw_ver = await _safe_eth_call(
                evidence,
                network,
                identity_registry,
                _encode_address_call(ERC3643_SELECTORS["isVerified"], holder),
                block_tag,
            )
            diag_ver, holder_verified = _classify_abi_bool(st_ver, raw_ver)
            diagnostics["holder_is_verified"] = diag_ver
            if holder_verified is None:
                unknowns.append("holder_eligibility_unavailable")
            elif not holder_verified:
                risk_indicators.append("holder_not_verified_in_identity_registry")
        else:
            unknowns.append("holder_eligibility_unknown_no_identity_registry")

        holder_checks = {
            "address": holder,
            "is_frozen": holder_frozen,
            "frozen_tokens_base_units": frozen_tokens,
            "identity_verified": holder_verified,
        }

    provider_outage = (
        diag_ir in PROVIDER_FAILURE_CODES and diag_comp in PROVIDER_FAILURE_CODES
    )
    if provider_outage:
        status = "unknown"
    elif erc3643_detected and not unknowns:
        status = "observed"
    else:
        status = "partial_or_non_erc3643"

    return {
        "schema": "erc3643-preflight.1",
        "network": network,
        "network_identity": str(expected_chain_id),
        "token": token,
        "holder": holder,
        "checked_at": checked_at,
        "observation_block": dict(observation_block),
        "status": status,
        "erc3643_detected": erc3643_detected,
        "controls": controls,
        "call_diagnostics": diagnostics,
        "holder_checks": holder_checks,
        "risk_indicators": risk_indicators,
        "unknowns": unknowns,
        "limitations": base_limitations,
    }
