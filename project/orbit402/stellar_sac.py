"""Soroban RPC & SEP-41 Stellar Asset Contract (SAC) settlement engine."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Protocol

from stellar_sdk import (
    Address,
    Keypair,
    SorobanServer,
    TransactionBuilder,
    TransactionEnvelope,
    auth,
    scval,
    xdr as stellar_xdr,
)
from stellar_sdk.soroban_rpc import GetTransactionStatus, SendTransactionStatus

from .config import StellarConfig, explorer_tx_url


@dataclass(frozen=True)
class SettlementResult:
    """Verified on-chain Soroban transaction settlement metadata."""

    tx_hash: str
    ledger: int
    sac_contract: str
    amount_stroops: int
    payer: str
    recipient: str
    sponsor: str
    explorer_url: str


@dataclass(frozen=True)
class VerifiedAuthEntry:
    """Cryptographically & structurally validated SorobanAuthorizationEntry fields."""

    entry: stellar_xdr.SorobanAuthorizationEntry
    signer_address: str
    contract_id: str
    function_name: str
    from_address: str
    to_address: str
    amount_stroops: int
    expiration_ledger: int
    nonce: int


class SettlementBackend(Protocol):
    """Abstract Soroban settlement backend (real Testnet RPC or mocked in unit tests)."""

    config: StellarConfig

    def get_latest_ledger(self) -> int: ...

    def get_balance_stroops(self, account_id: str) -> int: ...

    def get_allowance_stroops(self, owner: str, spender: str) -> int: ...

    def verify_transfer_auth_entry(
        self,
        auth_entry_xdr: str,
        *,
        expected_sac: str,
        expected_recipient: str,
        expected_amount_stroops: int,
        current_ledger: int,
        max_ledger: int,
    ) -> VerifiedAuthEntry: ...

    def submit_sponsored_transfer(
        self,
        sponsor_kp: Keypair,
        verified_auth: VerifiedAuthEntry,
    ) -> SettlementResult: ...

    def verify_push_transfer_tx(
        self,
        tx_hash: str,
        *,
        expected_sac: str,
        expected_recipient: str,
        min_amount_stroops: int,
        min_ledger: int,
    ) -> SettlementResult: ...

    def verify_approve_tx(
        self,
        tx_hash: str,
        *,
        expected_sac: str,
        expected_owner: str,
        expected_spender: str,
        min_amount_stroops: int,
        min_expiration_ledger: int,
    ) -> int: ...

    def submit_transfer_from(
        self,
        sponsor_kp: Keypair,
        *,
        owner: str,
        recipient: str,
        amount_stroops: int,
    ) -> SettlementResult: ...


def build_sac_transfer_auth_entry(
    agent_kp: Keypair,
    *,
    sac_contract: str,
    recipient: str,
    amount_stroops: int,
    valid_until_ledger: int,
    network_passphrase: str,
) -> str:
    """Sign ONLY a CAP-71-02 SorobanAuthorizationEntry for SAC transfer (0 XLM gas to agent)."""
    from_sc = scval.to_address(agent_kp.public_key)
    to_sc = scval.to_address(recipient)
    amt_sc = scval.to_int128(amount_stroops)
    contract_addr_xdr = scval.to_address(sac_contract).address
    invoke_fn = stellar_xdr.InvokeContractArgs(
        contract_address=contract_addr_xdr,
        function_name=stellar_xdr.SCSymbol(b"transfer"),
        args=[from_sc, to_sc, amt_sc],
    )
    invocation = stellar_xdr.SorobanAuthorizedInvocation(
        function=stellar_xdr.SorobanAuthorizedFunction(
            type=stellar_xdr.SorobanAuthorizedFunctionType.SOROBAN_AUTHORIZED_FUNCTION_TYPE_CONTRACT_FN,
            contract_fn=invoke_fn,
        ),
        sub_invocations=[],
    )
    signed = auth.authorize_invocation(
        signer=agent_kp,
        address=agent_kp.public_key,
        valid_until_ledger_sequence=valid_until_ledger,
        invocation=invocation,
        network_passphrase=network_passphrase,
        credentials_type=stellar_xdr.SorobanCredentialsType.SOROBAN_CREDENTIALS_ADDRESS_V2,
    )
    return signed.to_xdr()


def inspect_transfer_auth_entry(
    auth_entry_xdr: str,
    *,
    expected_sac: str,
    expected_recipient: str,
    expected_amount_stroops: int,
    current_ledger: int,
    max_ledger: int,
) -> VerifiedAuthEntry:
    """Strictly parse and validate a client-supplied SorobanAuthorizationEntry XDR."""
    try:
        entry = stellar_xdr.SorobanAuthorizationEntry.from_xdr(auth_entry_xdr)
    except Exception as exc:
        raise ValueError(f"Invalid SorobanAuthorizationEntry XDR: {exc}") from exc

    cred_type = entry.credentials.type
    if cred_type == stellar_xdr.SorobanCredentialsType.SOROBAN_CREDENTIALS_ADDRESS_V2:
        addr_cred = entry.credentials.address_v2
    elif cred_type == stellar_xdr.SorobanCredentialsType.SOROBAN_CREDENTIALS_ADDRESS:
        addr_cred = entry.credentials.address
    else:
        raise ValueError(f"Unsupported Soroban credentials type: {cred_type}")

    if addr_cred is None:
        raise ValueError("Missing address credentials in auth entry")

    signer_address = Address.from_xdr_sc_address(addr_cred.address).address
    exp_ledger = int(addr_cred.signature_expiration_ledger.uint32)
    nonce = int(addr_cred.nonce.int64)

    if exp_ledger < current_ledger:
        raise ValueError(
            f"Authorization entry expired (exp={exp_ledger} < current={current_ledger})"
        )
    if exp_ledger > max_ledger + 2:
        raise ValueError(
            f"Authorization entry expiration {exp_ledger} exceeds challenge max_ledger {max_ledger}"
        )

    root = entry.root_invocation
    if root.sub_invocations:
        raise ValueError("Unexpected sub_invocations in SAC transfer authorization entry")
    if (
        root.function.type
        != stellar_xdr.SorobanAuthorizedFunctionType.SOROBAN_AUTHORIZED_FUNCTION_TYPE_CONTRACT_FN
        or root.function.contract_fn is None
    ):
        raise ValueError("Authorization root invocation must be a contract function call")

    fn = root.function.contract_fn
    contract_id = Address.from_xdr_sc_address(fn.contract_address).address
    fn_name = fn.function_name.sc_symbol.decode("utf-8")

    if contract_id != expected_sac:
        raise ValueError(f"Contract mismatch: got {contract_id}, expected {expected_sac}")
    if fn_name != "transfer":
        raise ValueError(f"Function mismatch: got {fn_name}, expected 'transfer'")
    if len(fn.args) != 3:
        raise ValueError(f"Expected 3 args for transfer, got {len(fn.args)}")

    from_addr = scval.from_address(fn.args[0]).address
    to_addr = scval.from_address(fn.args[1]).address
    amount_val = scval.from_int128(fn.args[2])

    if from_addr != signer_address:
        raise ValueError(f"Signer {signer_address} does not match transfer 'from' {from_addr}")
    if to_addr != expected_recipient:
        raise ValueError(f"Recipient mismatch: got {to_addr}, expected {expected_recipient}")
    if amount_val != expected_amount_stroops:
        raise ValueError(
            f"Amount mismatch: got {amount_val} stroops, expected {expected_amount_stroops}"
        )

    return VerifiedAuthEntry(
        entry=entry,
        signer_address=signer_address,
        contract_id=contract_id,
        function_name=fn_name,
        from_address=from_addr,
        to_address=to_addr,
        amount_stroops=amount_val,
        expiration_ledger=exp_ledger,
        nonce=nonce,
    )


class SorobanSACClient:
    """Live Stellar Testnet Soroban RPC engine for SEP-41 SAC operations."""

    def __init__(self, config: StellarConfig | None = None) -> None:
        self.config = config or StellarConfig()
        self.rpc = SorobanServer(self.config.rpc_url)
        self._submit_lock = threading.RLock()

    def get_latest_ledger(self) -> int:
        return int(self.rpc.get_latest_ledger().sequence)

    def get_balance_stroops(self, account_id: str) -> int:
        """Query exact SEP-41 SAC balance via read-only Soroban simulation."""
        acct = self.rpc.load_account(account_id)
        tx = (
            TransactionBuilder(acct, self.config.network_passphrase, base_fee=100)
            .append_invoke_contract_function_op(
                contract_id=self.config.sac_contract_id,
                function_name="balance",
                parameters=[scval.to_address(account_id)],
            )
            .set_timeout(30)
            .build()
        )
        sim = self.rpc.simulate_transaction(tx)
        if sim.error or not sim.results:
            raise RuntimeError(f"Failed to query SAC balance: {sim.error}")
        return int(scval.from_int128(stellar_xdr.SCVal.from_xdr(sim.results[0].xdr)))

    def get_allowance_stroops(self, owner: str, spender: str) -> int:
        """Query live on-chain SEP-41 SAC allowance(owner, spender) via read-only simulation."""
        acct = self.rpc.load_account(spender)
        tx = (
            TransactionBuilder(acct, self.config.network_passphrase, base_fee=100)
            .append_invoke_contract_function_op(
                contract_id=self.config.sac_contract_id,
                function_name="allowance",
                parameters=[scval.to_address(owner), scval.to_address(spender)],
            )
            .set_timeout(30)
            .build()
        )
        sim = self.rpc.simulate_transaction(tx)
        if sim.error or not sim.results:
            raise RuntimeError(f"Failed to query SAC allowance: {sim.error}")
        return int(scval.from_int128(stellar_xdr.SCVal.from_xdr(sim.results[0].xdr)))

    def verify_transfer_auth_entry(
        self,
        auth_entry_xdr: str,
        *,
        expected_sac: str,
        expected_recipient: str,
        expected_amount_stroops: int,
        current_ledger: int,
        max_ledger: int,
    ) -> VerifiedAuthEntry:
        return inspect_transfer_auth_entry(
            auth_entry_xdr,
            expected_sac=expected_sac,
            expected_recipient=expected_recipient,
            expected_amount_stroops=expected_amount_stroops,
            current_ledger=current_ledger,
            max_ledger=max_ledger,
        )

    def submit_sponsored_transfer(
        self,
        sponsor_kp: Keypair,
        verified_auth: VerifiedAuthEntry,
    ) -> SettlementResult:
        """Submit SAC transfer with Sponsor paying gas and Agent authorizing via AuthEntry."""
        with self._submit_lock:
            sponsor_acct = self.rpc.load_account(sponsor_kp.public_key)
            tx = (
                TransactionBuilder(
                    sponsor_acct,
                    self.config.network_passphrase,
                    base_fee=self.config.base_fee_stroops,
                )
                .append_invoke_contract_function_op(
                    contract_id=verified_auth.contract_id,
                    function_name="transfer",
                    parameters=[
                        scval.to_address(verified_auth.from_address),
                        scval.to_address(verified_auth.to_address),
                        scval.to_int128(verified_auth.amount_stroops),
                    ],
                    auth=[verified_auth.entry],
                )
                .set_timeout(30)
                .build()
            )
            sim = self.rpc.simulate_transaction(tx)
            if sim.error:
                raise ValueError(f"Soroban simulation rejected transfer: {sim.error}")
            prepared = self.rpc.prepare_transaction(tx, sim)
            prepared.sign(sponsor_kp)
            sent = self.rpc.send_transaction(prepared)
            if sent.status not in (
                SendTransactionStatus.PENDING,
                SendTransactionStatus.DUPLICATE,
            ):
                raise RuntimeError(
                    f"Soroban send_transaction failed: status={sent.status}, error={sent.error_result_xdr}"
                )
            res = self.rpc.poll_transaction(sent.hash, max_attempts=30)
            if res.status != GetTransactionStatus.SUCCESS:
                raise RuntimeError(f"Transaction {sent.hash} did not succeed: {res.status}")
            return SettlementResult(
                tx_hash=sent.hash,
                ledger=int(res.ledger or 0),
                sac_contract=verified_auth.contract_id,
                amount_stroops=verified_auth.amount_stroops,
                payer=verified_auth.from_address,
                recipient=verified_auth.to_address,
                sponsor=sponsor_kp.public_key,
                explorer_url=explorer_tx_url(sent.hash),
            )

    def submit_direct_transfer(
        self,
        agent_kp: Keypair,
        *,
        recipient: str,
        amount_stroops: int,
    ) -> SettlementResult:
        """MPP Push mode: Agent directly submits and signs a Soroban SAC transfer."""
        with self._submit_lock:
            acct = self.rpc.load_account(agent_kp.public_key)
            tx = (
                TransactionBuilder(
                    acct,
                    self.config.network_passphrase,
                    base_fee=self.config.base_fee_stroops,
                )
                .append_invoke_contract_function_op(
                    contract_id=self.config.sac_contract_id,
                    function_name="transfer",
                    parameters=[
                        scval.to_address(agent_kp.public_key),
                        scval.to_address(recipient),
                        scval.to_int128(amount_stroops),
                    ],
                )
                .set_timeout(30)
                .build()
            )
            prepared = self.rpc.prepare_transaction(tx)
            prepared.sign(agent_kp)
            sent = self.rpc.send_transaction(prepared)
            if sent.status != SendTransactionStatus.PENDING:
                raise RuntimeError(f"Direct transfer send failed: {sent.status}")
            res = self.rpc.poll_transaction(sent.hash, max_attempts=30)
            if res.status != GetTransactionStatus.SUCCESS:
                raise RuntimeError(f"Direct transfer {sent.hash} failed: {res.status}")
            return SettlementResult(
                tx_hash=sent.hash,
                ledger=int(res.ledger or 0),
                sac_contract=self.config.sac_contract_id,
                amount_stroops=amount_stroops,
                payer=agent_kp.public_key,
                recipient=recipient,
                sponsor=agent_kp.public_key,
                explorer_url=explorer_tx_url(sent.hash),
            )

    def verify_push_transfer_tx(
        self,
        tx_hash: str,
        *,
        expected_sac: str,
        expected_recipient: str,
        min_amount_stroops: int,
        min_ledger: int,
    ) -> SettlementResult:
        """Independently verify an on-chain MPP Push SAC transfer tx via Soroban RPC."""
        res = self.rpc.get_transaction(tx_hash)
        if res.status != GetTransactionStatus.SUCCESS:
            raise ValueError(f"Push tx {tx_hash} is not SUCCESS (status={res.status})")
        ledger = int(res.ledger or 0)
        if ledger < min_ledger:
            raise ValueError(f"Push tx ledger {ledger} predates challenge ledger {min_ledger}")
        if not res.envelope_xdr:
            raise ValueError("Missing envelope_xdr in getTransaction response")

        env = TransactionEnvelope.from_xdr(res.envelope_xdr, self.config.network_passphrase)
        for op in env.transaction.operations:
            op_xdr = op.to_xdr_object()
            if (
                op_xdr.body.type == stellar_xdr.OperationType.INVOKE_HOST_FUNCTION
                and op_xdr.body.invoke_host_function_op is not None
            ):
                hf = op_xdr.body.invoke_host_function_op.host_function
                if (
                    hf.type == stellar_xdr.HostFunctionType.HOST_FUNCTION_TYPE_INVOKE_CONTRACT
                    and hf.invoke_contract is not None
                ):
                    ic = hf.invoke_contract
                    cid = Address.from_xdr_sc_address(ic.contract_address).address
                    fn_name = ic.function_name.sc_symbol.decode("utf-8")
                    if cid == expected_sac and fn_name == "transfer" and len(ic.args) == 3:
                        from_addr = scval.from_address(ic.args[0]).address
                        to_addr = scval.from_address(ic.args[1]).address
                        amount = int(scval.from_int128(ic.args[2]))
                        if to_addr == expected_recipient and amount >= min_amount_stroops:
                            return SettlementResult(
                                tx_hash=tx_hash,
                                ledger=ledger,
                                sac_contract=cid,
                                amount_stroops=amount,
                                payer=from_addr,
                                recipient=to_addr,
                                sponsor=env.transaction.source.account_id,
                                explorer_url=explorer_tx_url(tx_hash),
                            )
        raise ValueError(f"Push tx {tx_hash} does not contain matching SAC transfer")

    def submit_approve(
        self,
        agent_kp: Keypair,
        *,
        spender: str,
        amount_stroops: int,
        expiration_ledger: int,
    ) -> tuple[str, int]:
        """MPP Session Open: Agent executes SEP-41 SAC approve(from, spender, amount, exp)."""
        with self._submit_lock:
            acct = self.rpc.load_account(agent_kp.public_key)
            tx = (
                TransactionBuilder(
                    acct,
                    self.config.network_passphrase,
                    base_fee=self.config.base_fee_stroops,
                )
                .append_invoke_contract_function_op(
                    contract_id=self.config.sac_contract_id,
                    function_name="approve",
                    parameters=[
                        scval.to_address(agent_kp.public_key),
                        scval.to_address(spender),
                        scval.to_int128(amount_stroops),
                        scval.to_uint32(expiration_ledger),
                    ],
                )
                .set_timeout(30)
                .build()
            )
            prepared = self.rpc.prepare_transaction(tx)
            prepared.sign(agent_kp)
            sent = self.rpc.send_transaction(prepared)
            if sent.status != SendTransactionStatus.PENDING:
                raise RuntimeError(f"SAC approve send failed: {sent.status}")
            res = self.rpc.poll_transaction(sent.hash, max_attempts=30)
            if res.status != GetTransactionStatus.SUCCESS:
                raise RuntimeError(f"SAC approve {sent.hash} failed: {res.status}")
            return sent.hash, int(res.ledger or 0)

    def verify_approve_tx(
        self,
        tx_hash: str,
        *,
        expected_sac: str,
        expected_owner: str,
        expected_spender: str,
        min_amount_stroops: int,
        min_expiration_ledger: int,
    ) -> int:
        """Independently verify an on-chain SEP-41 SAC approve() transaction."""
        res = self.rpc.get_transaction(tx_hash)
        if res.status != GetTransactionStatus.SUCCESS or not res.envelope_xdr:
            raise ValueError(f"Approve tx {tx_hash} is not SUCCESS")
        env = TransactionEnvelope.from_xdr(res.envelope_xdr, self.config.network_passphrase)
        for op in env.transaction.operations:
            op_xdr = op.to_xdr_object()
            if (
                op_xdr.body.type == stellar_xdr.OperationType.INVOKE_HOST_FUNCTION
                and op_xdr.body.invoke_host_function_op is not None
            ):
                hf = op_xdr.body.invoke_host_function_op.host_function
                if (
                    hf.type == stellar_xdr.HostFunctionType.HOST_FUNCTION_TYPE_INVOKE_CONTRACT
                    and hf.invoke_contract is not None
                ):
                    ic = hf.invoke_contract
                    cid = Address.from_xdr_sc_address(ic.contract_address).address
                    fn_name = ic.function_name.sc_symbol.decode("utf-8")
                    if cid == expected_sac and fn_name == "approve" and len(ic.args) == 4:
                        owner = scval.from_address(ic.args[0]).address
                        spender = scval.from_address(ic.args[1]).address
                        amount = int(scval.from_int128(ic.args[2]))
                        exp_ledger = int(scval.from_uint32(ic.args[3]))
                        if (
                            owner == expected_owner
                            and spender == expected_spender
                            and amount >= min_amount_stroops
                            and exp_ledger >= min_expiration_ledger
                        ):
                            return int(res.ledger or 0)
        raise ValueError(f"Approve tx {tx_hash} does not match expected SAC approve parameters")

    def submit_transfer_from(
        self,
        sponsor_kp: Keypair,
        *,
        owner: str,
        recipient: str,
        amount_stroops: int,
    ) -> SettlementResult:
        """MPP Session Settle: Sponsor executes SEP-41 SAC transfer_from for exact metered total."""
        with self._submit_lock:
            acct = self.rpc.load_account(sponsor_kp.public_key)
            tx = (
                TransactionBuilder(
                    acct,
                    self.config.network_passphrase,
                    base_fee=self.config.base_fee_stroops,
                )
                .append_invoke_contract_function_op(
                    contract_id=self.config.sac_contract_id,
                    function_name="transfer_from",
                    parameters=[
                        scval.to_address(sponsor_kp.public_key),
                        scval.to_address(owner),
                        scval.to_address(recipient),
                        scval.to_int128(amount_stroops),
                    ],
                )
                .set_timeout(30)
                .build()
            )
            prepared = self.rpc.prepare_transaction(tx)
            prepared.sign(sponsor_kp)
            sent = self.rpc.send_transaction(prepared)
            if sent.status != SendTransactionStatus.PENDING:
                raise RuntimeError(f"SAC transfer_from send failed: {sent.status}")
            res = self.rpc.poll_transaction(sent.hash, max_attempts=30)
            if res.status != GetTransactionStatus.SUCCESS:
                raise RuntimeError(f"SAC transfer_from {sent.hash} failed: {res.status}")
            return SettlementResult(
                tx_hash=sent.hash,
                ledger=int(res.ledger or 0),
                sac_contract=self.config.sac_contract_id,
                amount_stroops=amount_stroops,
                payer=owner,
                recipient=recipient,
                sponsor=sponsor_kp.public_key,
                explorer_url=explorer_tx_url(sent.hash),
            )
