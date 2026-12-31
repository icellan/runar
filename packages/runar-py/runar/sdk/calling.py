"""Transaction construction for method invocation."""

from __future__ import annotations
from runar.sdk.types import RunarArtifact, Utxo
from runar.sdk.deployment import (
    fee_for_size,
    _to_le32, _to_le64, _encode_varint, _reverse_hex,
    _varint_byte_size, build_p2pkh_script,
)


def call_tx_version(artifact: RunarArtifact, method_name: str) -> int:
    """The nVersion a call to ``method_name`` needs. A method with
    ``bindingVariant`` "all" derives a signature that nodes accept only above
    version 1 (F-0901); every other spend stays at version 1."""
    for m in artifact.abi.methods:
        if m.is_public and m.name == method_name:
            return 2 if m.binding_variant == 'all' else 1
    return 1


def build_call_transaction(
    current_utxo: Utxo,
    unlocking_script: str,
    new_locking_script: str,
    new_satoshis: int,
    change_address: str,
    change_script: str = '',
    additional_utxos: list[Utxo] | None = None,
    fee_rate: int = 100,
    contract_outputs: list[dict] | None = None,
    additional_contract_inputs: list[dict] | None = None,
    data_outputs: list[dict] | None = None,
    locktime: int | None = None,
    sequence: int | None = None,
    version: int = 1,
) -> tuple[str, int, int]:
    """Build a raw transaction that spends a contract UTXO.

    contract_outputs: list of {"script": str, "satoshis": int} for multi-output.
    additional_contract_inputs: list of {"utxo": Utxo, "unlocking_script": str}
        for additional contract inputs (e.g. merge).
    data_outputs: list of {"script": str, "satoshis": int} declared via
        `this.addDataOutput(...)` in the method body. Emitted between
        contract (state) outputs and the change output in declaration
        order — matching the compile-time continuation-hash layout.
    locktime: override the call tx's nLockTime. None → defaults to 0 (legacy).
        Set for contracts that assert extractLocktime(preimage) >= deadline
        (e.g. auction close/claim).
    sequence: override the nSequence written onto every input (issue #131).
        None → 0xfffffffe when a non-zero locktime is set (so nLockTime is
        consensus-enforced), else 0xffffffff (final, legacy).
    version: nVersion of the call tx, from ``call_tx_version``.

    Returns (tx_hex, input_count, change_amount).
    """
    # Sequence (issue #131): an all-0xffffffff input set makes nLockTime a
    # consensus no-op. When a non-zero locktime is set, default every input to
    # 0xfffffffe (non-final) so the locktime is actually enforced. Explicit
    # sequence always wins.
    input_sequence_hex = _to_le32(resolve_input_sequence(locktime, sequence))

    extra_contract_inputs = additional_contract_inputs or []
    additional = additional_utxos or []
    resolved_data_outputs = data_outputs or []
    all_utxos = (
        [current_utxo]
        + [ci['utxo'] for ci in extra_contract_inputs]
        + additional
    )

    total_input = sum(u.satoshis for u in all_utxos)

    # Determine contract outputs: multi-output takes priority over single
    resolved_contract_outputs: list[dict] = []
    if contract_outputs:
        resolved_contract_outputs = contract_outputs
    elif new_locking_script:
        sats = new_satoshis if new_satoshis > 0 else current_utxo.satoshis
        resolved_contract_outputs = [{'script': new_locking_script, 'satoshis': sats}]

    contract_output_sats = (
        sum(co['satoshis'] for co in resolved_contract_outputs)
        + sum(do['satoshis'] for do in resolved_data_outputs)
    )

    # Estimate fee using actual script sizes
    input0_size = (
        32 + 4 +
        _varint_byte_size(len(unlocking_script) // 2) +
        len(unlocking_script) // 2 +
        4
    )
    extra_contract_inputs_size = 0
    for ci in extra_contract_inputs:
        ci_script = ci['unlocking_script']
        extra_contract_inputs_size += (
            32 + 4 +
            _varint_byte_size(len(ci_script) // 2) +
            len(ci_script) // 2 +
            4
        )
    additional_inputs_size = len(additional) * 148  # P2PKH
    inputs_size = input0_size + extra_contract_inputs_size + additional_inputs_size

    outputs_size = 0
    for co in resolved_contract_outputs:
        s = co['script']
        outputs_size += 8 + _varint_byte_size(len(s) // 2) + len(s) // 2
    for do in resolved_data_outputs:
        s = do['script']
        outputs_size += 8 + _varint_byte_size(len(s) // 2) + len(s) // 2
    if change_address or change_script:
        outputs_size += 34  # P2PKH change

    estimated_size = 10 + inputs_size + outputs_size
    fee = fee_for_size(estimated_size, fee_rate)

    change = total_input - contract_output_sats - fee

    # Fail closed only when the inputs cannot cover the (non-change) contract +
    # data outputs — the tx would spend more than it takes in and can never
    # confirm (finding C3). Do NOT throw merely because change < 0: an
    # exact-cover continuation (issue #116) keeps the full input value and adds
    # no funding, so change == -fee (negative) even though the zero-fee tx is
    # valid and the covenant accepts a no-change spend. contract_output_sats
    # already includes data outputs; the change output is still omitted below
    # whenever change <= 0.
    if total_input < contract_output_sats:
        raise ValueError(
            f"build_call_transaction: insufficient funds. "
            f"Need {contract_output_sats + fee} sats, have {total_input}"
        )

    # Build raw transaction
    tx = ''
    tx += _to_le32(version)
    tx += _encode_varint(len(all_utxos))

    # Input 0: contract UTXO with unlocking script
    tx += _reverse_hex(current_utxo.txid)
    tx += _to_le32(current_utxo.output_index)
    tx += _encode_varint(len(unlocking_script) // 2)
    tx += unlocking_script
    tx += input_sequence_hex

    # Additional contract inputs (with their own unlocking scripts)
    for ci in extra_contract_inputs:
        ci_utxo = ci['utxo']
        ci_script = ci['unlocking_script']
        tx += _reverse_hex(ci_utxo.txid)
        tx += _to_le32(ci_utxo.output_index)
        tx += _encode_varint(len(ci_script) // 2)
        tx += ci_script
        tx += input_sequence_hex

    # P2PKH funding inputs (unsigned)
    for utxo in additional:
        tx += _reverse_hex(utxo.txid)
        tx += _to_le32(utxo.output_index)
        tx += '00'
        tx += input_sequence_hex

    # Outputs
    num_outputs = len(resolved_contract_outputs) + len(resolved_data_outputs)
    if change > 0 and (change_address or change_script):
        num_outputs += 1
    tx += _encode_varint(num_outputs)

    # Contract outputs
    for co in resolved_contract_outputs:
        tx += _to_le64(co['satoshis'])
        s = co['script']
        tx += _encode_varint(len(s) // 2)
        tx += s

    # Data outputs (from this.addDataOutput in method body). Emitted after
    # state outputs and before change to match the continuation hash.
    for do in resolved_data_outputs:
        tx += _to_le64(do['satoshis'])
        s = do['script']
        tx += _encode_varint(len(s) // 2)
        tx += s

    # Change output
    if change > 0 and (change_address or change_script):
        actual_change_script = change_script or build_p2pkh_script(change_address)
        tx += _to_le64(change)
        tx += _encode_varint(len(actual_change_script) // 2)
        tx += actual_change_script

    # Locktime: default 0 (legacy); overridable via locktime for contracts
    # asserting extractLocktime(preimage) >= deadline.
    tx += _to_le32(locktime if locktime is not None else 0)

    return tx, len(all_utxos), change if change > 0 else 0


def resolve_input_sequence(
    locktime: int | None,
    sequence: int | None,
) -> int:
    """Resolve the nSequence for a call tx's inputs (issue #131).

    An all-0xffffffff input set makes nLockTime a consensus no-op, so a
    locktime-gated method would be script-enforced (via extractLocktime) yet
    NOT consensus-enforced. When a non-zero locktime is set we therefore
    default every input to 0xfffffffe (non-final, enforceable). Explicit
    ``sequence`` always wins; with no/zero locktime we keep the legacy
    0xffffffff.

    Shared by ``build_call_transaction`` and the terminal-path tx builder so
    both sites stay byte-consistent.
    """
    if sequence is not None:
        return sequence
    if locktime is not None and locktime != 0:
        return 0xFFFFFFFE
    return 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Fee estimation
# ---------------------------------------------------------------------------

_P2PKH_INPUT_SIZE = 148
_P2PKH_OUTPUT_SIZE = 34
_TX_OVERHEAD = 10


def estimate_call_fee(
    locking_script_byte_len: int,
    unlocking_script_byte_len: int,
    num_funding_inputs: int,
    fee_rate: int = 100,
) -> int:
    """Estimate the fee for a method call transaction.

    Args:
        locking_script_byte_len:   Byte length of the contract locking script.
        unlocking_script_byte_len: Byte length of the unlocking script.
        num_funding_inputs:        Number of P2PKH funding inputs.
        fee_rate:                  Fee rate in satoshis per KB (default: 100).

    Returns:
        Estimated fee in satoshis.
    """
    contract_input_size = (
        32 + 4 +
        _varint_byte_size(unlocking_script_byte_len) +
        unlocking_script_byte_len +
        4
    )
    funding_inputs_size = num_funding_inputs * _P2PKH_INPUT_SIZE
    contract_output_size = (
        8 +
        _varint_byte_size(locking_script_byte_len) +
        locking_script_byte_len
    )
    change_output_size = _P2PKH_OUTPUT_SIZE
    tx_size = (
        _TX_OVERHEAD +
        contract_input_size +
        funding_inputs_size +
        contract_output_size +
        change_output_size
    )
    return fee_for_size(tx_size, fee_rate)


# What a terminal call may always burn as fee (F-0071).
TERMINAL_FEE_FLOOR_SATS = 50_000
# Above the floor, a terminal call may pay this many times the estimated fee (F-0071).
TERMINAL_FEE_MULTIPLE = 10


def terminal_fee_bound(tx_size_bytes: int, fee_rate: int) -> int:
    """The highest fee a terminal call with ``terminal_outputs`` may pay without
    ``CallOptions.allow_high_fee`` (F-0071). Identical in all seven SDKs:

        max(50_000, 10 * ceil(tx_size_bytes * max(fee_rate, 100) / 1000))

    The estimate is the one the builders use (size times sat/KB). A provider rate
    below the 100 sat/KB default does not lower the bound, so a caller who pays
    the default rate for a large script is never refused.
    """
    estimate = max(fee_for_size(tx_size_bytes, fee_rate), fee_for_size(tx_size_bytes, 100))
    return max(TERMINAL_FEE_FLOOR_SATS, TERMINAL_FEE_MULTIPLE * estimate)


def insert_unlocking_script(tx_hex: str, input_index: int, unlock_script: str) -> str:
    """Replace the scriptSig of a specific input with the given unlocking script."""
    pos = 0

    # Skip version (4 bytes = 8 hex chars)
    pos += 8

    # Read input count
    input_count, ic_len = _read_varint_hex(tx_hex, pos)
    pos += ic_len

    if input_index >= input_count:
        raise ValueError(
            f"insert_unlocking_script: input index {input_index} out of range ({input_count} inputs)"
        )

    for i in range(input_count):
        # Skip prevTxid (32 bytes = 64 hex chars)
        pos += 64
        # Skip prevOutputIndex (4 bytes = 8 hex chars)
        pos += 8

        # Read scriptSig length
        script_len, sl_len = _read_varint_hex(tx_hex, pos)

        if i == input_index:
            new_script_byte_len = len(unlock_script) // 2
            new_varint = _encode_varint(new_script_byte_len)
            before = tx_hex[:pos]
            after = tx_hex[pos + sl_len + script_len * 2:]
            return before + new_varint + unlock_script + after

        # Skip scriptSig + sequence
        pos += sl_len + script_len * 2 + 8

    raise ValueError(f"insert_unlocking_script: input index {input_index} out of range")


def _read_varint_hex(hex_str: str, pos: int) -> tuple[int, int]:
    """Read a Bitcoin varint from hex. Returns (value, hex_chars_consumed)."""
    first = int(hex_str[pos:pos + 2], 16)
    if first < 0xFD:
        return first, 2
    if first == 0xFD:
        lo = int(hex_str[pos + 2:pos + 4], 16)
        hi = int(hex_str[pos + 4:pos + 6], 16)
        return lo | (hi << 8), 6
    if first == 0xFE:
        b = bytes.fromhex(hex_str[pos + 2:pos + 10])
        return int.from_bytes(b, 'little'), 10
    # 0xFF
    b = bytes.fromhex(hex_str[pos + 2:pos + 18])
    return int.from_bytes(b, 'little'), 18
