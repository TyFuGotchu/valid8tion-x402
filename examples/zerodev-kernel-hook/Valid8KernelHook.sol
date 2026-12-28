// SPDX-License-Identifier: MIT
pragma solidity ^0.8.23;

/// @notice Minimal ERC-7579 module interfaces. No external imports are required.
interface IERC7579Module {
    function onInstall(bytes calldata data) external payable;
    function onUninstall(bytes calldata data) external payable;
    function isModuleType(uint256 moduleTypeId) external view returns (bool);
    function isInitialized(address smartAccount) external view returns (bool);
}

/// @notice ERC-7579 hook interface used by ZeroDev Kernel v3/v4 (MODULE_TYPE_HOOK = 4).
interface IERC7579Hook is IERC7579Module {
    function preCheck(address msgSender, uint256 msgValue, bytes calldata msgData)
        external
        payable
        returns (bytes memory hookData);

    function postCheck(bytes calldata hookData) external payable;
}

/// @title Valid8KernelHook
/// @notice Pre-settlement circuit breaker for autonomous Base USDC execution on ZeroDev Kernel.
/// @dev Zero external dependencies. Attach this hook to a non-root (regular/session-key) agent
/// validator or executor. In Kernel, root/sudo validations bypass hooks, so the owner keeps an
/// un-hooked recovery path. Kernel calls preCheck with msg.sender == the smart account and
/// msgData == the full execute(bytes32,bytes) or executeFromExecutor(bytes32,bytes) calldata.
///
/// Flow:
///   1. The smart account registers a Valid8-signed EIP-712 ClearancePass with
///      registerClearancePass(pass, signature). The account may do this through its sudo/root
///      path, or through the hooked validator as a registration-only single self-call.
///   2. The next single-call execution through the hooked validator must target the configured
///      guardedToken (Base USDC by default) and call ERC-20 transfer or approve. preCheck verifies
///      the stored ClearancePass, the EIP-712 signature, expiry, single-use nonce, target and
///      amount cap, then marks the nonce used and clears the pending pass before execution.
///
/// Every failure reverts. Batch, delegatecall, unknown selectors, wrong signer, expired passes,
/// replayed nonces, wrong recipients and over-limit amounts are all rejected before settlement.
contract Valid8KernelHook is IERC7579Hook {
    // ---------------------------------------------------------------------
    // Constants
    // ---------------------------------------------------------------------

    uint256 public constant MODULE_TYPE_HOOK = 4;

    /// @notice ERC-7579 CALLTYPE_SINGLE. Batch (0x01), static (0xfe) and delegatecall (0xff) revert.
    bytes1 internal constant CALLTYPE_SINGLE = bytes1(0x00);

    /// @notice Base Mainnet USDC (6 decimals).
    address public constant BASE_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;

    bytes4 internal constant EXECUTE_SELECTOR = bytes4(0xe9ae5c53); // execute(bytes32,bytes)
    bytes4 internal constant EXECUTE_FROM_EXECUTOR_SELECTOR = bytes4(0xd691c964); // executeFromExecutor(bytes32,bytes)
    bytes4 internal constant TRANSFER_SELECTOR = bytes4(0xa9059cbb); // transfer(address,uint256)
    bytes4 internal constant APPROVE_SELECTOR = bytes4(0x095ea7b3); // approve(address,uint256)
    bytes4 internal constant REGISTER_CLEARANCE_PASS_SELECTOR =
        bytes4(keccak256("registerClearancePass((address,address,address,uint256,uint64,bytes32),bytes)"));

    // ---------------------------------------------------------------------
    // EIP-712
    // ---------------------------------------------------------------------

    string public constant EIP712_NAME = "Valid8KernelHook";
    string public constant EIP712_VERSION = "1";

    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant CLEARANCE_PASS_TYPEHASH =
        keccak256("ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)");

    /// @notice EIP-2 low-s upper bound: secp256k1n / 2.
    uint256 internal constant ECDSA_LOW_S_MAX =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ---------------------------------------------------------------------
    // Types and storage
    // ---------------------------------------------------------------------

    struct ClearancePass {
        address smartAccount;
        address target;
        address token;
        uint256 maxAmount;
        uint64 validUntil;
        bytes32 nonce;
    }

    struct AccountConfig {
        address valid8Signer;
        address guardedToken;
        bool initialized;
    }

    /// @notice Per-smart-account hook configuration. keyed by the smart account address.
    mapping(address => AccountConfig) public configs;

    /// @notice Single-use nonce registry: usedNonces[smartAccount][nonce] == true after consumption.
    mapping(address => mapping(bytes32 => bool)) public usedNonces;

    /// @notice Pending ClearancePass registered by a smart account for its next guarded execution.
    mapping(address => ClearancePass) public pendingPass;

    mapping(address => bytes) private _pendingSignature;

    // ---------------------------------------------------------------------
    // Events and errors
    // ---------------------------------------------------------------------

    event HookInstalled(address indexed smartAccount, address valid8Signer, address guardedToken);
    event HookUninstalled(address indexed smartAccount);
    event ClearancePassRegistered(
        address indexed smartAccount,
        bytes32 indexed nonce,
        address target,
        uint256 maxAmount,
        uint64 validUntil
    );
    event ClearancePassConsumed(
        address indexed smartAccount,
        bytes32 indexed nonce,
        address target,
        address recipient,
        uint256 amount
    );

    error ZeroAddress();
    error HookAlreadyInitialized(address smartAccount);
    error HookNotInitialized(address smartAccount);
    error InvalidInitData(uint256 length);
    error UnsupportedExecutionSelector(bytes4 selector);
    error InvalidExecutionCalldata();
    error UnsupportedCallType(bytes1 callType);
    error UnsupportedTarget(address target);
    error NativeValueNotAllowed();
    error PassRequired();
    error PassAccountMismatch(address expected, address actual);
    error PassTokenMismatch(address expected, address actual);
    error PassExpired(uint64 validUntil, uint256 timestamp);
    error PassAlreadyUsed(bytes32 nonce);
    error UnsupportedTokenSelector(bytes4 selector);
    error InvalidTokenCalldata(uint256 length);
    error SignatureLengthInvalid(uint256 length);
    error SignatureVInvalid(uint8 v);
    error SignatureSInvalid(uint256 s);
    error SignatureSignerZero();
    error SignerMismatch(address expected, address recovered);
    error RecipientMismatch(address expected, address actual);
    error AmountExceedsMax(uint256 maxAmount, uint256 amount);

    // ---------------------------------------------------------------------
    // ERC-7579 module lifecycle
    // ---------------------------------------------------------------------

    /// @notice Install the hook for the calling smart account.
    /// @dev Kernel passes hook init data after its leading 0xff flag, so `data` is
    /// abi.encode(address valid8Signer, address guardedToken). Zero addresses are rejected.
    function onInstall(bytes calldata data) external payable override {
        if (configs[msg.sender].initialized) revert HookAlreadyInitialized(msg.sender);
        if (data.length != 64) revert InvalidInitData(data.length);

        (address valid8Signer, address guardedToken) = abi.decode(data, (address, address));
        if (valid8Signer == address(0) || guardedToken == address(0)) revert ZeroAddress();

        configs[msg.sender] = AccountConfig({
            valid8Signer: valid8Signer,
            guardedToken: guardedToken,
            initialized: true
        });

        emit HookInstalled(msg.sender, valid8Signer, guardedToken);
    }

    /// @notice Uninstall the hook for the calling smart account and clear its pending pass.
    /// @dev Consumed nonces stay recorded so a reinstall cannot replay an old pass.
    function onUninstall(bytes calldata) external payable override {
        if (!configs[msg.sender].initialized) revert HookNotInitialized(msg.sender);

        delete configs[msg.sender];
        delete pendingPass[msg.sender];
        delete _pendingSignature[msg.sender];

        emit HookUninstalled(msg.sender);
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == MODULE_TYPE_HOOK;
    }

    function isInitialized(address smartAccount) external view override returns (bool) {
        return configs[smartAccount].initialized;
    }

    // ---------------------------------------------------------------------
    // Clearance pass registration
    // ---------------------------------------------------------------------

    /// @notice Register a Valid8-signed EIP-712 ClearancePass for the caller smart account.
    /// @dev Pattern A (default): the smart account calls this function before the guarded execute.
    /// It may be called through the sudo/root path, or through the hooked validator as a single
    /// self-call (preCheck explicitly allows only this selector for target == address(this)).
    /// Pattern B (bundled/custom flow): a custom validator or executor can include this call in
    /// its own pre-execution flow, or verify the same ClearancePass directly from hook calldata in
    /// a custom account. Both patterns share the checks below and in preCheck.
    ///
    /// The pass is bound to msg.sender (the smart account), the guarded token and a single-use
    /// nonce. The signature is verified immediately and stored for preCheck to verify again before
    /// consumption, so an invalid pass cannot be consumed even if it is registered.
    function registerClearancePass(ClearancePass calldata pass, bytes calldata signature) external {
        AccountConfig storage cfg = configs[msg.sender];
        if (!cfg.initialized) revert HookNotInitialized(msg.sender);
        if (pass.smartAccount != msg.sender) revert PassAccountMismatch(msg.sender, pass.smartAccount);
        if (pass.target == address(0)) revert ZeroAddress();
        if (pass.token != cfg.guardedToken) revert PassTokenMismatch(cfg.guardedToken, pass.token);
        if (block.timestamp > pass.validUntil) revert PassExpired(pass.validUntil, block.timestamp);
        if (usedNonces[msg.sender][pass.nonce]) revert PassAlreadyUsed(pass.nonce);

        ClearancePass memory passMem = pass;
        bytes memory signatureMem = signature;
        _verifySigner(cfg.valid8Signer, passMem, signatureMem);

        pendingPass[msg.sender] = passMem;
        _pendingSignature[msg.sender] = signatureMem;

        emit ClearancePassRegistered(
            msg.sender,
            pass.nonce,
            pass.target,
            pass.maxAmount,
            pass.validUntil
        );
    }

    // ---------------------------------------------------------------------
    // ERC-7579 hook checks
    // ---------------------------------------------------------------------

    /// @notice Verify (and consume) the pending Valid8 ClearancePass before a single execution.
    /// @dev Fails closed on every deviation. The smart account is msg.sender (the account calls
    /// the hook); the Kernel-supplied msgSender parameter is typically the EntryPoint.
    function preCheck(address, uint256, bytes calldata msgData)
        external
        payable
        override
        returns (bytes memory hookData)
    {
        address smartAccount = msg.sender;
        AccountConfig storage cfg = configs[smartAccount];
        if (!cfg.initialized) revert HookNotInitialized(smartAccount);

        (address target, uint256 callValue, bytes calldata callData) = _decodeSingleExecution(msgData);

        // Registration-only self-call: permits the agent validator to register its own pass in a
        // prior UserOp. No funds move and no pass is consumed by this branch.
        if (
            target == address(this) && callValue == 0 && callData.length >= 4
                && bytes4(callData[:4]) == REGISTER_CLEARANCE_PASS_SELECTOR
        ) {
            return "";
        }

        if (target != cfg.guardedToken) revert UnsupportedTarget(target);
        if (callValue != 0) revert NativeValueNotAllowed();

        ClearancePass memory pass = pendingPass[smartAccount];
        bytes memory signature = _pendingSignature[smartAccount];
        if (pass.smartAccount == address(0) || signature.length == 0) revert PassRequired();

        if (pass.smartAccount != smartAccount) revert PassAccountMismatch(smartAccount, pass.smartAccount);
        if (pass.token != cfg.guardedToken) revert PassTokenMismatch(cfg.guardedToken, pass.token);
        if (pass.target == address(0)) revert ZeroAddress();
        if (block.timestamp > pass.validUntil) revert PassExpired(pass.validUntil, block.timestamp);
        if (usedNonces[smartAccount][pass.nonce]) revert PassAlreadyUsed(pass.nonce);

        _verifySigner(cfg.valid8Signer, pass, signature);

        (address recipient, uint256 amount) = _decodeTokenCall(callData);
        if (recipient != pass.target) revert RecipientMismatch(pass.target, recipient);
        if (amount > pass.maxAmount) revert AmountExceedsMax(pass.maxAmount, amount);

        usedNonces[smartAccount][pass.nonce] = true;
        delete pendingPass[smartAccount];
        delete _pendingSignature[smartAccount];

        emit ClearancePassConsumed(smartAccount, pass.nonce, target, recipient, amount);

        hookData = abi.encode(pass.nonce);
    }

    /// @notice Called by the smart account after successful execution. No state changes are needed.
    function postCheck(bytes calldata) external payable override {}

    // ---------------------------------------------------------------------
    // EIP-712 helpers (public for offchain/test parity)
    // ---------------------------------------------------------------------

    /// @notice EIP-712 domain separator bound to block.chainid and this hook contract.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TYPEHASH,
                keccak256(bytes(EIP712_NAME)),
                keccak256(bytes(EIP712_VERSION)),
                block.chainid,
                address(this)
            )
        );
    }

    /// @notice EIP-712 digest signed by Valid8's live Base EVM ECDSA signer.
    function hashClearancePass(ClearancePass calldata pass) external view returns (bytes32) {
        ClearancePass memory passMem = pass;
        return _hashClearancePass(passMem);
    }

    // ---------------------------------------------------------------------
    // Internal verification
    // ---------------------------------------------------------------------

    function _hashClearancePass(ClearancePass memory pass) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                CLEARANCE_PASS_TYPEHASH,
                pass.smartAccount,
                pass.target,
                pass.token,
                pass.maxAmount,
                pass.validUntil,
                pass.nonce
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function _verifySigner(address expectedSigner, ClearancePass memory pass, bytes memory signature) internal view {
        address recovered = _recoverStrict(_hashClearancePass(pass), signature);
        if (recovered != expectedSigner) revert SignerMismatch(expectedSigner, recovered);
    }

    /// @dev Strict ECDSA: 65-byte signature, v in {27, 28}, EIP-2 low-s, nonzero recovered address.
    function _recoverStrict(bytes32 digest, bytes memory signature) internal pure returns (address recovered) {
        if (signature.length != 65) revert SignatureLengthInvalid(signature.length);

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            v := byte(0, mload(add(signature, 0x60)))
        }

        if (v != 27 && v != 28) revert SignatureVInvalid(v);
        if (uint256(s) > ECDSA_LOW_S_MAX) revert SignatureSInvalid(uint256(s));

        recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0)) revert SignatureSignerZero();
    }

    /// @dev Decode Kernel/ERC-7579 execute(bytes32,bytes) or executeFromExecutor(bytes32,bytes).
    /// Single-call executionCalldata is abi.encodePacked(address target, uint256 value, bytes callData).
    function _decodeSingleExecution(bytes calldata msgData)
        internal
        pure
        returns (address target, uint256 callValue, bytes calldata callData)
    {
        if (msgData.length < 4) revert InvalidExecutionCalldata();
        bytes4 selector = bytes4(msgData[:4]);
        if (selector != EXECUTE_SELECTOR && selector != EXECUTE_FROM_EXECUTOR_SELECTOR) {
            revert UnsupportedExecutionSelector(selector);
        }

        // msgData[4:] = abi.encode(bytes32 mode, bytes executionCalldata)
        if (msgData.length < 68) revert InvalidExecutionCalldata();
        bytes32 mode = bytes32(msgData[4:36]);
        if (mode[0] != CALLTYPE_SINGLE) revert UnsupportedCallType(mode[0]);

        uint256 offset = uint256(bytes32(msgData[36:68]));
        if (offset != 0x40) revert InvalidExecutionCalldata();
        uint256 execLenPos = 4 + offset;
        if (msgData.length < execLenPos + 32) revert InvalidExecutionCalldata();
        uint256 execLen = uint256(bytes32(msgData[execLenPos:execLenPos + 32]));
        uint256 execStart = execLenPos + 32;
        uint256 execEnd = execStart + execLen;
        // Standard ABI encoding right-pads dynamic bytes with zero bytes to a 32-byte boundary.
        if (execEnd > msgData.length || msgData.length - execEnd > 31) revert InvalidExecutionCalldata();
        for (uint256 i = execEnd; i < msgData.length; i++) {
            if (msgData[i] != bytes1(0)) revert InvalidExecutionCalldata();
        }

        bytes calldata executionCalldata = msgData[execStart:execEnd];
        if (executionCalldata.length < 52) revert InvalidExecutionCalldata();

        assembly ("memory-safe") {
            target := shr(96, calldataload(executionCalldata.offset))
            callValue := calldataload(add(executionCalldata.offset, 20))
        }
        callData = executionCalldata[52:];
    }

    /// @dev Decode an exact 68-byte ERC-20 transfer(address,uint256) or approve(address,uint256).
    function _decodeTokenCall(bytes calldata callData)
        internal
        pure
        returns (address recipient, uint256 amount)
    {
        if (callData.length != 68) revert InvalidTokenCalldata(callData.length);
        bytes4 selector = bytes4(callData[:4]);
        if (selector != TRANSFER_SELECTOR && selector != APPROVE_SELECTOR) {
            revert UnsupportedTokenSelector(selector);
        }

        assembly ("memory-safe") {
            recipient := and(
                calldataload(add(callData.offset, 4)),
                0xffffffffffffffffffffffffffffffffffffffff
            )
            amount := calldataload(add(callData.offset, 36))
        }
    }
}
